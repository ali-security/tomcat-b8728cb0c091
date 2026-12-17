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
package org.apache.catalina.authenticator;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Session;
import org.apache.catalina.session.StandardSession;

/*
 * The URL FORM authentication redirects to after a successful login must
 * never be a protocol relative URL (CVE-2023-41080).
 */
public class TestFormAuthenticatorSavedRequestURL {

    @Test
    public void testNoSavedRequest() {
        FormAuthenticator authenticator = new FormAuthenticator();
        Assert.assertNull(authenticator.savedRequestURL(new StandardSession(null)));
    }


    @Test
    public void testNormalURI() {
        doTest("/app/protected", null, "/app/protected");
    }


    @Test
    public void testNormalURIWithQueryString() {
        doTest("/app/protected", "a=b", "/app/protected?a=b");
    }


    @Test
    public void testRootURI() {
        doTest("/", null, "/");
    }


    @Test
    public void testDoubleSlashInPath() {
        doTest("/app//protected", null, "/app//protected");
    }


    @Test
    public void testProtocolRelative() {
        doTest("//evil.example.com/protected", null, "/evil.example.com/protected");
    }


    @Test
    public void testProtocolRelativeWithQueryString() {
        doTest("//evil.example.com/protected", "a=b",
                "/evil.example.com/protected?a=b");
    }


    @Test
    public void testProtocolRelativeMultipleSlashes() {
        doTest("////evil.example.com/protected", null,
                "/evil.example.com/protected");
    }


    @Test
    public void testOnlySlashes() {
        doTest("//", null, "/");
    }


    private void doTest(String requestURI, String queryString, String expected) {
        SavedRequest saved = new SavedRequest();
        saved.setMethod("GET");
        saved.setRequestURI(requestURI);
        saved.setQueryString(queryString);

        Session session = new StandardSession(null);
        session.setNote(Constants.FORM_REQUEST_NOTE, saved);

        FormAuthenticator authenticator = new FormAuthenticator();
        String result = authenticator.savedRequestURL(session);

        Assert.assertEquals(expected, result);
        Assert.assertFalse("Protocol relative redirect: " + result,
                result.startsWith("//"));
    }
}
