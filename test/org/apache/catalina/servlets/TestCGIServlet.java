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
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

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

    private static final String ARGS_MARKER = "CGI-ARGS";

    private static final String ARGS_SCRIPT =
            "echo \"Content-Type: text/plain\"" + "\n" +
            "echo \"\"" + "\n" +
            "echo \"" + ARGS_MARKER + "\"" + "\n" +
            "echo \"ARGC=[$#]\"" + "\n" +
            "echo \"ARG1=[$1]\"" + "\n" +
            "echo \"ARG2=[$2]\"" + "\n";

    /* The default cmdLineArgumentsDecoded pattern on Windows. */
    private static final String WINDOWS_DEFAULT_DECODED_PATTERN = "[a-zA-Z0-9\\Q-_.\\/:\\E]+";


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


    /*
     * CVE-2019-0232. Command line arguments generated from the query string
     * must not be passed to the CGI script unless explicitly enabled.
     */
    @Test
    public void testCmdLineArgumentsDisabledByDefault() throws Exception {
        Assume.assumeFalse(isWindows());

        ByteChunk res = new ByteChunk();
        int rc = doArgsRequest(null, "foo+bar", res);

        String body = res.toString();
        Assert.assertEquals(body, HttpServletResponse.SC_OK, rc);
        Assert.assertTrue(body, body.contains(ARGS_MARKER));
        Assert.assertTrue(body, body.contains("ARGC=[0]"));
    }


    /*
     * When enabled, valid command line arguments are passed to the CGI script.
     */
    @Test
    public void testCmdLineArgumentsEnabled() throws Exception {
        Assume.assumeFalse(isWindows());

        Map<String,String> initParameters = new HashMap<>();
        initParameters.put("enableCmdLineArguments", "true");

        ByteChunk res = new ByteChunk();
        int rc = doArgsRequest(initParameters, "foo+bar", res);

        String body = res.toString();
        Assert.assertEquals(body, HttpServletResponse.SC_OK, rc);
        Assert.assertTrue(body, body.contains(ARGS_MARKER));
        Assert.assertTrue(body, body.contains("ARGC=[2]"));
        Assert.assertTrue(body, body.contains("ARG1=[foo]"));
        Assert.assertTrue(body, body.contains("ARG2=[bar]"));
    }


    /*
     * CVE-2019-0232. A decoded command line argument that contains characters
     * that may be used to inject commands when Java passes the arguments to the
     * OS (Windows is the known problem case so the Windows default pattern is
     * used here) must cause the request to be rejected and the CGI script must
     * not be executed.
     */
    @Test
    public void testCmdLineArgumentDecodedInjectionRejected01() throws Exception {
        doTestCmdLineArgumentDecodedRejected("%26dir");
    }


    @Test
    public void testCmdLineArgumentDecodedInjectionRejected02() throws Exception {
        doTestCmdLineArgumentDecodedRejected("foo+%22%26dir");
    }


    @Test
    public void testCmdLineArgumentDecodedInjectionRejected03() throws Exception {
        doTestCmdLineArgumentDecodedRejected("%7Cdir");
    }


    @Test
    public void testCmdLineArgumentDecodedInjectionRejected04() throws Exception {
        doTestCmdLineArgumentDecodedRejected("%3Cfoo");
    }


    private void doTestCmdLineArgumentDecodedRejected(String queryString) throws Exception {
        Assume.assumeFalse(isWindows());

        Map<String,String> initParameters = new HashMap<>();
        initParameters.put("enableCmdLineArguments", "true");
        initParameters.put("cmdLineArgumentsDecoded", WINDOWS_DEFAULT_DECODED_PATTERN);

        ByteChunk res = new ByteChunk();
        int rc = doArgsRequest(initParameters, queryString, res);

        String body = res.toString();
        Assert.assertEquals("Query string [" + queryString + "] Response body [" + body + "]",
                HttpServletResponse.SC_NOT_FOUND, rc);
        Assert.assertFalse(body, body.contains(ARGS_MARKER));
    }


    /*
     * Arguments that match the restrictive decoded pattern are still passed.
     */
    @Test
    public void testCmdLineArgumentDecodedAllowed() throws Exception {
        Assume.assumeFalse(isWindows());

        Map<String,String> initParameters = new HashMap<>();
        initParameters.put("enableCmdLineArguments", "true");
        initParameters.put("cmdLineArgumentsDecoded", WINDOWS_DEFAULT_DECODED_PATTERN);

        ByteChunk res = new ByteChunk();
        int rc = doArgsRequest(initParameters, "foo.txt+a%2Fb", res);

        String body = res.toString();
        Assert.assertEquals(body, HttpServletResponse.SC_OK, rc);
        Assert.assertTrue(body, body.contains(ARGS_MARKER));
        Assert.assertTrue(body, body.contains("ARGC=[2]"));
        Assert.assertTrue(body, body.contains("ARG1=[foo.txt]"));
        Assert.assertTrue(body, body.contains("ARG2=[a/b]"));
    }


    /*
     * An encoded command line argument that does not match the configured
     * cmdLineArgumentsEncoded pattern must cause the request to be rejected.
     */
    @Test
    public void testCmdLineArgumentEncodedRejected() throws Exception {
        Assume.assumeFalse(isWindows());

        Map<String,String> initParameters = new HashMap<>();
        initParameters.put("enableCmdLineArguments", "true");
        initParameters.put("cmdLineArgumentsEncoded", "[a-zA-Z0-9]+");

        ByteChunk res = new ByteChunk();
        int rc = doArgsRequest(initParameters, "foo+%22bar", res);

        String body = res.toString();
        Assert.assertEquals(body, HttpServletResponse.SC_NOT_FOUND, rc);
        Assert.assertFalse(body, body.contains(ARGS_MARKER));
    }


    private int doArgsRequest(Map<String,String> initParameters, String queryString,
            ByteChunk res) throws Exception {
        File appDir = createApp();
        File script = new File(appDir, "WEB-INF/cgi/args.sh");
        Files.write(script.toPath(), ARGS_SCRIPT.getBytes(StandardCharsets.ISO_8859_1));

        Tomcat tomcat = getTomcatInstance();
        Context ctx = tomcat.addContext("", appDir.getAbsolutePath());

        Wrapper w = Tomcat.addServlet(ctx, "cgi", new CGIServlet());
        w.addInitParameter("cgiPathPrefix", CGI_PREFIX);
        w.addInitParameter("executable", "/bin/sh");
        if (initParameters != null) {
            for (Map.Entry<String,String> entry : initParameters.entrySet()) {
                w.addInitParameter(entry.getKey(), entry.getValue());
            }
        }
        ctx.addServletMappingDecoded("/cgi-bin/*", "cgi");

        tomcat.start();

        return getUrl("http://localhost:" + getPort() + "/cgi-bin/args.sh?" + queryString,
                res, null);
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
