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
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Locale;

import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.authenticator.BasicAuthenticator;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;

/*
 * The CGI scripts used by these tests are "executed" with cat so that no
 * script interpreter is required. cat writes the script content, which is a
 * valid CGI response, to stdout.
 */
public class TestCGIServlet extends TomcatBaseTest {

    private static final String CGI_SCRIPT_CONTENT = "Content-Type: text/plain\r\n\r\nCGI-OK";

    private static final String CGI_PREFIX = "WEB-INF/cgi";


    @Test
    public void testScriptFound() throws Exception {
        Assume.assumeFalse(isWindows());

        File appDir = createApp();
        File script = new File(appDir, "WEB-INF/cgi/test.cgi");
        writeScript(script);

        ByteChunk res = new ByteChunk();
        int rc = doRequest(appDir, CGI_PREFIX, "/cgi-bin/*", null, "/cgi-bin/test.cgi", res);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertEquals("CGI-OK", res.toString());
    }


    @Test
    public void testScriptFoundWithPathInfo() throws Exception {
        Assume.assumeFalse(isWindows());

        File appDir = createApp();
        File script = new File(appDir, "WEB-INF/cgi/sub/test.cgi");
        writeScript(script);

        ByteChunk res = new ByteChunk();
        int rc = doRequest(appDir, CGI_PREFIX, "/cgi-bin/*", null,
                "/cgi-bin/sub/test.cgi/extra/path", res);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertEquals("CGI-OK", res.toString());
    }


    /*
     * The CGI script must only be found if the case of the request matches the
     * case of the script. On case insensitive file systems, a case variant must
     * not be used to bypass security constraints configured for the script.
     */
    @Test
    public void testScriptCaseVariantNotFound() throws Exception {
        File appDir = createApp();
        File script = new File(appDir, "WEB-INF/cgi/test.cgi");
        writeScript(script);

        ByteChunk res = new ByteChunk();
        int rc = doRequest(appDir, CGI_PREFIX, "/cgi-bin/*", null, "/cgi-bin/TEST.CGI", res);

        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
    }


    /*
     * Simulates a case insensitive file system on a case sensitive one: the
     * case variant TEST.CGI resolves to the file test.cgi, exactly as it would
     * on a case insensitive file system. The security constraint protects
     * /cgi-bin/test.cgi. Requesting the case variant must not execute the
     * protected script.
     */
    @Test
    public void testScriptCaseVariantConstraintBypass() throws Exception {
        Assume.assumeFalse(isWindows());

        File appDir = createApp();
        File script = new File(appDir, "WEB-INF/cgi/test.cgi");
        writeScript(script);
        createSymbolicLink(new File(appDir, "WEB-INF/cgi/TEST.CGI"), script);

        ByteChunk res = new ByteChunk();
        int rc = doRequest(appDir, CGI_PREFIX, "/cgi-bin/*", "/cgi-bin/test.cgi",
                "/cgi-bin/test.cgi", res);
        // The constraint is enforced for the exact name
        Assert.assertEquals(HttpServletResponse.SC_UNAUTHORIZED, rc);

        res.recycle();
        rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/TEST.CGI", res, null);
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        Assert.assertFalse(res.toString().contains("CGI-OK"));
    }


    /*
     * As above but the case variant is in a directory name rather than the
     * script name.
     */
    @Test
    public void testScriptCaseVariantDirectoryNotFound() throws Exception {
        Assume.assumeFalse(isWindows());

        File appDir = createApp();
        File subDir = new File(appDir, "WEB-INF/cgi/sub");
        File script = new File(subDir, "test.cgi");
        writeScript(script);
        createSymbolicLink(new File(appDir, "WEB-INF/cgi/SUB"), subDir);

        ByteChunk res = new ByteChunk();
        int rc = doRequest(appDir, CGI_PREFIX, "/cgi-bin/*", null, "/cgi-bin/SUB/test.cgi", res);

        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        Assert.assertFalse(res.toString().contains("CGI-OK"));
    }


    /*
     * The CGI script must be located via the web application's resources so
     * the resource checks (case sensitivity, canonical path and linking
     * restrictions) are applied. Since allowLinking is false by default, a
     * script that is a symbolic link must not be found.
     */
    @Test
    public void testScriptSymlinkNotFound() throws Exception {
        Assume.assumeFalse(isWindows());

        File appDir = createApp();
        File outsideScript = createOutsideScript();

        File link = new File(appDir, "WEB-INF/cgi/link.cgi");
        createSymbolicLink(link, outsideScript);

        ByteChunk res = new ByteChunk();
        int rc = doRequest(appDir, CGI_PREFIX, "/cgi-bin/*", null, "/cgi-bin/link.cgi", res);

        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
    }


    /*
     * Without a cgiPathPrefix the search for the script starts at the root of
     * the web application.
     */
    @Test
    public void testScriptFoundNoPrefix() throws Exception {
        Assume.assumeFalse(isWindows());

        File appDir = createApp();
        File script = new File(appDir, "test.cgi");
        writeScript(script);

        ByteChunk res = new ByteChunk();
        int rc = doRequest(appDir, null, "/cgi-bin/*", null, "/cgi-bin/test.cgi", res);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertEquals("CGI-OK", res.toString());
    }


    @Test
    public void testScriptSymlinkNotFoundNoPrefix() throws Exception {
        Assume.assumeFalse(isWindows());

        File appDir = createApp();
        File outsideScript = createOutsideScript();

        File link = new File(appDir, "link.cgi");
        createSymbolicLink(link, outsideScript);

        ByteChunk res = new ByteChunk();
        int rc = doRequest(appDir, null, "/cgi-bin/*", null, "/cgi-bin/link.cgi", res);

        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
    }


    @Test
    public void testScriptFoundExtensionMapping() throws Exception {
        Assume.assumeFalse(isWindows());

        File appDir = createApp();
        File script = new File(appDir, "dir/test.cgi");
        writeScript(script);

        ByteChunk res = new ByteChunk();
        int rc = doRequest(appDir, null, "*.cgi", null, "/dir/test.cgi", res);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertEquals("CGI-OK", res.toString());
    }


    @Test
    public void testScriptCaseVariantConstraintBypassExtensionMapping() throws Exception {
        Assume.assumeFalse(isWindows());

        File appDir = createApp();
        File script = new File(appDir, "dir/test.cgi");
        writeScript(script);
        createSymbolicLink(new File(appDir, "dir/Test.cgi"), script);

        ByteChunk res = new ByteChunk();
        int rc = doRequest(appDir, null, "*.cgi", "/dir/test.cgi", "/dir/test.cgi", res);
        // The constraint is enforced for the exact name
        Assert.assertEquals(HttpServletResponse.SC_UNAUTHORIZED, rc);

        res.recycle();
        rc = getUrl("http://localhost:" + getPort() + "/dir/Test.cgi", res, null);
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        Assert.assertFalse(res.toString().contains("CGI-OK"));
    }


    private static boolean isWindows() {
        return System.getProperty("os.name").toLowerCase(Locale.ENGLISH).startsWith("windows");
    }


    private File createApp() {
        File appDir = new File(getTemporaryDirectory(), "cgi-app");
        File cgiDir = new File(appDir, CGI_PREFIX);
        Assert.assertTrue(cgiDir.mkdirs() || cgiDir.isDirectory());
        addDeleteOnTearDown(appDir);
        return appDir;
    }


    private File createOutsideScript() throws IOException {
        File outsideDir = new File(getTemporaryDirectory(), "cgi-outside");
        Assert.assertTrue(outsideDir.mkdirs() || outsideDir.isDirectory());
        addDeleteOnTearDown(outsideDir);
        File outsideScript = new File(outsideDir, "outside.cgi");
        writeScript(outsideScript);
        return outsideScript;
    }


    private void writeScript(File script) throws IOException {
        File parent = script.getParentFile();
        Assert.assertTrue(parent.mkdirs() || parent.isDirectory());
        Files.write(script.toPath(), CGI_SCRIPT_CONTENT.getBytes(StandardCharsets.ISO_8859_1));
    }


    private void createSymbolicLink(File link, File target) {
        try {
            Files.createSymbolicLink(link.toPath(), target.toPath());
        } catch (IOException | UnsupportedOperationException e) {
            Assume.assumeNoException(e);
        }
    }


    private int doRequest(File appDir, String cgiPathPrefix, String mapping,
            String protectedPattern, String uri, ByteChunk res) throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctx = tomcat.addContext("", appDir.getAbsolutePath());

        Wrapper w = Tomcat.addServlet(ctx, "cgi", new CGIServlet());
        if (cgiPathPrefix != null) {
            w.addInitParameter("cgiPathPrefix", cgiPathPrefix);
        }
        w.addInitParameter("executable", "cat");
        ctx.addServletMappingDecoded(mapping, "cgi");

        if (protectedPattern != null) {
            SecurityCollection collection = new SecurityCollection();
            collection.addPatternDecoded(protectedPattern);

            SecurityConstraint sc = new SecurityConstraint();
            sc.addAuthRole("cgi");
            sc.addCollection(collection);
            ctx.addConstraint(sc);

            LoginConfig lc = new LoginConfig();
            lc.setAuthMethod("BASIC");
            ctx.setLoginConfig(lc);

            ctx.getPipeline().addValve(new BasicAuthenticator());
        }

        tomcat.start();

        return getUrl("http://localhost:" + getPort() + uri, res, null);
    }
}
