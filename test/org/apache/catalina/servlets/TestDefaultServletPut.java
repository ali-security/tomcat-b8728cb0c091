/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.servlets;

import java.io.File;
import java.io.FilenameFilter;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;

import javax.servlet.ServletContext;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;

import static org.apache.catalina.startup.SimpleHttpClient.CRLF;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.SimpleHttpClient;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

@RunWith(Parameterized.class)
public class TestDefaultServletPut extends TomcatBaseTest {

    private static final String START_TEXT= "Starting text";
    private static final String START_LEN = Integer.toString(START_TEXT.length());
    private static final String PATCH_TEXT= "Ending *";
    private static final String PATCH_LEN = Integer.toString(PATCH_TEXT.length());
    private static final String END_TEXT= "Ending * text";

    @Parameterized.Parameters(name = "{index} rangeHeader [{0}]")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();

        // Valid partial PUT
        parameterSets.add(new Object[] {
                "Content-Range: bytes=0-" + PATCH_LEN + "/" + START_LEN + CRLF, Boolean.TRUE, END_TEXT });
        // Full PUT
        parameterSets.add(new Object[] {
                "", null, PATCH_TEXT });

        return parameterSets;
    }


    private File tempDocBase;

    @Parameter(0)
    public String contentRangeHeader;

    @Parameter(1)
    public Boolean contentRangeHeaderValid;

    @Parameter(2)
    public String expectedEndText;

    @Override
    public void setUp() throws Exception {
        super.setUp();
        tempDocBase = Files.createTempDirectory(getTemporaryDirectory().toPath(), "put").toFile();
    }


    /*
     * Replaces the text at the start of START_TEXT with PATCH_TEXT.
     */
    @Test
    public void testPut() throws Exception {
        // Configure a web app with a read/write default servlet
        Tomcat tomcat = getTomcatInstance();
        Context ctxt = tomcat.addContext("", tempDocBase.getAbsolutePath());

        Wrapper w = Tomcat.addServlet(ctxt, "default", DefaultServlet.class.getName());
        w.addInitParameter("readonly", "false");
        ctxt.addServletMappingDecoded("/", "default");

        tomcat.start();

        // Disable caching
        ctxt.getResources().setCachingAllowed(false);

        // Full PUT
        PutClient putClient = new PutClient(getPort());

        putClient.setRequest(new String[] {
                "PUT /test.txt HTTP/1.1" + CRLF +
                "Host: localhost:" + getPort() + CRLF +
                "Content-Length: " + START_LEN + CRLF +
                CRLF +
                START_TEXT
        });
        putClient.connect();
        putClient.processRequest(false);
        Assert.assertTrue(putClient.getResponseLine(), putClient.isResponse201());
        putClient.disconnect();

        putClient.reset();

        // Partial PUT
        putClient.connect();
        putClient.setRequest(new String[] {
                "PUT /test.txt HTTP/1.1" + CRLF +
                "Host: localhost:" + getPort() + CRLF +
                contentRangeHeader +
                "Content-Length: " + PATCH_LEN + CRLF +
                CRLF +
                PATCH_TEXT
        });
        putClient.processRequest(false);
        if (contentRangeHeaderValid == null) {
            // Not present (so will do a full PUT, replacing the existing)
            Assert.assertTrue(putClient.getResponseLine(), putClient.isResponse204());
        } else if (contentRangeHeaderValid.booleanValue()) {
            // Valid
            Assert.assertTrue(putClient.getResponseLine(), putClient.isResponse204());
        } else {
            // Not valid
            Assert.assertTrue(putClient.getResponseLine(), putClient.isResponse400());
        }

        // The partial PUT must not leave a temporary file behind in the work
        // directory. In particular, the name of the temporary file must not be
        // derived from the request path as that name is predictable.
        File tempDir = (File) ctxt.getServletContext().getAttribute(ServletContext.TEMPDIR);
        Assert.assertNotNull(tempDir);
        Assert.assertFalse(new File(tempDir, ".test.txt").exists());
        String[] tempFiles = tempDir.list(new FilenameFilter() {
            @Override
            public boolean accept(File dir, String name) {
                return name.contains("test.txt") || name.startsWith("put-part-");
            }
        });
        if (tempFiles != null) {
            Assert.assertEquals(Arrays.toString(tempFiles), 0, tempFiles.length);
        }

        // Check for the final resource
        String path = "http://localhost:" + getPort() + "/test.txt";
        ByteChunk responseBody = new ByteChunk();

        int rc = getUrl(path, responseBody, null);

        Assert.assertEquals(200,  rc);
        Assert.assertEquals(expectedEndText, responseBody.toString());
    }


    /*
     * CVE-2017-12617: a PUT to a path with a trailing '/' must not create a
     * file with the name minus the trailing '/' (e.g. a JSP that would then
     * be executed by the JSP servlet).
     */
    @Test
    public void testPutTrailingSlashDoesNotCreateFile() throws Exception {
        File dir = new File(tempDocBase, "dir");
        Assert.assertTrue(dir.mkdirs() || dir.isDirectory());

        Tomcat tomcat = getTomcatInstance();
        Context ctxt = tomcat.addContext("", tempDocBase.getAbsolutePath());

        Wrapper w = Tomcat.addServlet(ctxt, "default", DefaultServlet.class.getName());
        w.addInitParameter("readonly", "false");
        ctxt.addServletMappingDecoded("/", "default");

        tomcat.start();

        ctxt.getResources().setCachingAllowed(false);

        String body = "<% out.println(\"pwned\"); %>";

        doPutTrailingSlash("/evil.jsp/", body);
        Assert.assertFalse(new File(tempDocBase, "evil.jsp").exists());

        doPutTrailingSlash("/dir/evil.jsp/", body);
        Assert.assertFalse(new File(dir, "evil.jsp").exists());
    }


    private void doPutTrailingSlash(String uri, String body) throws Exception {
        PutClient putClient = new PutClient(getPort());
        putClient.setRequest(new String[] {
                "PUT " + uri + " HTTP/1.1" + CRLF +
                "Host: localhost:" + getPort() + CRLF +
                "Content-Length: " + body.length() + CRLF +
                "Connection: close" + CRLF +
                CRLF +
                body
        });
        putClient.connect();
        putClient.processRequest(false);
        Assert.assertTrue(putClient.getResponseLine(),
                putClient.responseLineStartsWith("HTTP/1.1 409"));
        putClient.disconnect();
    }


    private static class PutClient extends SimpleHttpClient {

        public PutClient(int port) {
            setPort(port);
        }


        public boolean isResponse201() {
            return responseLineStartsWith("HTTP/1.1 201");
        }


        public boolean isResponse204() {
            return responseLineStartsWith("HTTP/1.1 204");
        }


        @Override
        public boolean isResponseBodyOK() {
            return false;
        }
    }
}
