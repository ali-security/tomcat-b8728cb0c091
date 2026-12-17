/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.NonLoginAuthenticator;
import org.apache.catalina.servlets.DefaultServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;

public class TestStream extends Http2TestBase {

    /*
     * https://bz.apache.org/bugzilla/show_bug.cgi?id=61120
     */
    @Test
    public void testPathParam() throws Exception {

        enableHttp2();

        Tomcat tomcat = getTomcatInstance();

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");
        Tomcat.addServlet(ctxt, "pathparam", new PathParam());
        ctxt.addServletMappingDecoded("/pathparam", "pathparam");

        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        buildGetRequest(frameHeader, headersPayload, null, 3,
                "/pathparam;jsessionid=" + PathParam.EXPECTED_SESSION_ID);
        writeFrame(frameHeader, headersPayload);

        readSimpleGetResponse();

        Assert.assertEquals(
                "3-HeadersStart\n" +
                "3-Header-[:status]-[200]\n" +
                "3-Header-[content-type]-[text/plain;charset=UTF-8]\n" +
                "3-Header-[date]-[Wed, 11 Nov 2015 19:18:42 GMT]\n" +
                "3-HeadersEnd\n" +
                "3-Body-2\n" +
                "3-EndOfStream\n", output.getTrace());
    }


    /*
     * CVE-2017-7675. The :path pseudo-header must be normalized before it is
     * mapped. Control case: a normalizable path to a public resource is still
     * served.
     */
    @Test
    public void testPathNormalizedPublicResource() throws Exception {
        doTestPathTraversal("/foo/../public.txt", 200);
    }


    /*
     * CVE-2017-7675. Directory traversal into WEB-INF via dot segments.
     */
    @Test
    public void testPathTraversalWebInf() throws Exception {
        doTestPathTraversal("/foo/../WEB-INF/secret.txt", 404);
    }


    /*
     * CVE-2017-7675. Directory traversal into WEB-INF via encoded dot segments.
     */
    @Test
    public void testPathTraversalWebInfEncoded() throws Exception {
        doTestPathTraversal("/foo/%2e%2e/WEB-INF/secret.txt", 404);
    }


    /*
     * CVE-2017-7675. Security constraint bypass via dot segments.
     */
    @Test
    public void testPathTraversalSecurityConstraint() throws Exception {
        doTestPathTraversal("/foo/../protected/secret.txt", 403);
    }


    /*
     * CVE-2017-7675. Security constraint bypass via encoded dot segments.
     */
    @Test
    public void testPathTraversalSecurityConstraintEncoded() throws Exception {
        doTestPathTraversal("/foo/%2E%2E/protected/secret.txt", 403);
    }


    private void doTestPathTraversal(String path, int expectedStatus) throws Exception {

        enableHttp2();

        Tomcat tomcat = getTomcatInstance();

        File docBase = new File(getTemporaryDirectory(), "stream-docbase");
        addDeleteOnTearDown(docBase);
        writeFile(new File(docBase, "public.txt"), "PUBLIC");
        writeFile(new File(docBase, "WEB-INF/secret.txt"), "SECRET");
        writeFile(new File(docBase, "protected/secret.txt"), "SECRET");

        Context ctxt = tomcat.addContext("", docBase.getAbsolutePath());
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");
        Tomcat.addServlet(ctxt, "default", new DefaultServlet());
        ctxt.addServletMappingDecoded("/", "default");

        // An auth-constraint with no roles denies all access
        SecurityCollection collection = new SecurityCollection();
        collection.addPatternDecoded("/protected/*");
        SecurityConstraint constraint = new SecurityConstraint();
        constraint.addCollection(collection);
        constraint.setAuthConstraint(true);
        ctxt.addConstraint(constraint);
        LoginConfig lc = new LoginConfig();
        lc.setAuthMethod("NONE");
        ctxt.setLoginConfig(lc);
        ctxt.getPipeline().addValve(new NonLoginAuthenticator());

        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        buildGetRequest(frameHeader, headersPayload, null, 3, path);
        writeFrame(frameHeader, headersPayload);

        // Read the complete response, however many frames it spans
        while (!output.getTrace().contains("3-EndOfStream\n")) {
            parser.readFrame(true);
        }

        String trace = output.getTrace();
        String statusPrefix = "3-Header-[:status]-[";
        int start = trace.indexOf(statusPrefix);
        Assert.assertTrue(trace, start > -1);
        start += statusPrefix.length();
        String status = trace.substring(start, trace.indexOf(']', start));
        Assert.assertEquals(Integer.toString(expectedStatus), status);
    }


    private static void writeFile(File file, String content) throws IOException {
        File parent = file.getParentFile();
        if (!parent.isDirectory()) {
            Assert.assertTrue(parent.mkdirs());
        }
        try (OutputStream os = new FileOutputStream(file)) {
            os.write(content.getBytes(StandardCharsets.ISO_8859_1));
        }
    }


    private static final class PathParam extends HttpServlet {

        private static final long serialVersionUID = 1L;

        public static final String EXPECTED_SESSION_ID = "0123456789ABCDEF";

        @Override
        protected void doGet(HttpServletRequest request, HttpServletResponse response)
                throws ServletException, IOException {

            response.setContentType("text/plain");
            response.setCharacterEncoding("UTF-8");

            if (EXPECTED_SESSION_ID.equals(request.getRequestedSessionId())) {
                response.getWriter().write("OK");
            } else {
                response.getWriter().write("FAIL");
            }
        }
    }
}
