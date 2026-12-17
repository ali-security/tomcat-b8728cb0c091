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
package org.apache.catalina.realm;

import java.lang.reflect.Field;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Principal;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Hashtable;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

import javax.naming.AuthenticationException;
import javax.naming.Name;
import javax.naming.NameNotFoundException;
import javax.naming.NameParser;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.InvalidSearchFilterException;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.naming.ldap.LdapName;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.naming.NameParserImpl;
import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.util.security.MD5Encoder;
import org.easymock.EasyMock;

public class TestJNDIRealm {

    private static final String ALGORITHM = "MD5";

    private static final String USER = "test-user";
    private static final String PASSWORD = "test-password";
    private static final String REALM = "test-realm";

    private static final String NONCE = "test-nonce";
    private static final String HA2 = "test-md5a2";
    public static final String USER_PASSWORD_ATTR = "test-pwd";

    private static final String USER_PATTERN = "cn={0},ou=people";
    private static final String USER_DN = "cn=" + USER + ",ou=people";
    private static final String AUTHENTICATION_GSSAPI = "GSSAPI";
    private static final String AUTHENTICATION_EXTERNAL = "EXTERNAL";
    private static final String AUTHENTICATION_NONE = "none";
    private static final String AUTHENTICATION_SIMPLE = "simple";

    private static final String LDAP_PEOPLE = "ou=people";
    private static final String LDAP_GROUPS = "ou=groups";
    private static final String LDAP_PASSWORD_ATTR = "userPassword";
    private static final String LDAP_PASSWORD = "secret";

    private static MessageDigest md5Helper;

    @BeforeClass
    public static void setupClass() throws Exception {
        md5Helper = MessageDigest.getInstance(ALGORITHM);
    }

    @Test
    public void testAuthenticateWithoutUserPassword() throws Exception {
        // GIVEN
        JNDIRealm realm = buildRealm(PASSWORD);

        // WHEN
        String expectedResponse =
                MD5Encoder.encode(md5Helper.digest((ha1() + ":" + NONCE + ":" + HA2).getBytes()));
        Principal principal =
                realm.authenticate(USER, expectedResponse, NONCE, null, null, null, REALM, HA2);

        // THEN
        Assert.assertNull(principal);
    }

    @Test
    public void testAuthenticateWithUserPassword() throws Exception {
        // GIVEN
        JNDIRealm realm = buildRealm(PASSWORD);
        realm.setUserPassword(USER_PASSWORD_ATTR);

        // WHEN
        String expectedResponse =
                MD5Encoder.encode(md5Helper.digest((ha1() + ":" + NONCE + ":" + HA2).getBytes()));
        Principal principal =
                realm.authenticate(USER, expectedResponse, NONCE, null, null, null, REALM, HA2);

        // THEN
        Assert.assertTrue(principal instanceof GenericPrincipal);
        Assert.assertEquals(PASSWORD, ((GenericPrincipal)principal).getPassword());
    }

    @Test
    public void testAuthenticateWithUserPasswordAndCredentialHandler() throws Exception {
        // GIVEN
        JNDIRealm realm = buildRealm(ha1());
        realm.setCredentialHandler(buildCredentialHandler());
        realm.setUserPassword(USER_PASSWORD_ATTR);

        // WHEN
        String expectedResponse =
                MD5Encoder.encode(md5Helper.digest((ha1() + ":" + NONCE + ":" + HA2).getBytes()));
        Principal principal =
                realm.authenticate(USER, expectedResponse, NONCE, null, null, null, REALM, HA2);

        // THEN
        Assert.assertTrue(principal instanceof GenericPrincipal);
        Assert.assertEquals(ha1(), ((GenericPrincipal)principal).getPassword());
    }


    /*
     * HttpServletRequest.login(String, String) with authentication="GSSAPI"
     * must validate the provided password with a bind as the user rather than
     * with a GSSAPI SASL bind that ignores it.
     */
    @Test
    public void testAuthenticateGssapiBindAsUserInvalidPassword() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(AUTHENTICATION_GSSAPI);
        JNDIRealm realm = buildBindRealm(dirContext);

        // WHEN
        Principal principal = realm.authenticate(USER, "wrong-password");

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertNull(principal);
        assertEnvironmentRestored(dirContext, AUTHENTICATION_GSSAPI);
    }


    @Test
    public void testAuthenticateGssapiBindAsUserValidPassword() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(AUTHENTICATION_GSSAPI);
        JNDIRealm realm = buildBindRealm(dirContext);

        // WHEN
        Principal principal = realm.authenticate(USER, PASSWORD);

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertTrue(principal instanceof GenericPrincipal);
        Assert.assertEquals(USER, principal.getName());
        assertEnvironmentRestored(dirContext, AUTHENTICATION_GSSAPI);
    }


    @Test
    public void testBindAsUserGssapiInvalidPassword() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(AUTHENTICATION_GSSAPI);
        JNDIRealm realm = buildBindRealm(dirContext);
        JNDIRealm.User user = new JNDIRealm.User(USER, USER_DN, null, null, null);

        // WHEN
        boolean validated = realm.bindAsUser(dirContext, user, "wrong-password");

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertFalse(validated);
        assertEnvironmentRestored(dirContext, AUTHENTICATION_GSSAPI);
    }


    /*
     * HttpServletRequest.login(String, String) with a SASL mechanism other
     * than GSSAPI (here EXTERNAL, which authenticates with the TLS client
     * certificate of the server) must validate the provided password with a
     * simple bind as the user rather than with a SASL bind that ignores it.
     */
    @Test
    public void testAuthenticateExternalBindAsUserInvalidPassword() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(AUTHENTICATION_EXTERNAL);
        JNDIRealm realm = buildBindRealm(dirContext);

        // WHEN
        Principal principal = realm.authenticate(USER, "wrong-password");

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertNull(principal);
        assertEnvironmentRestored(dirContext, AUTHENTICATION_EXTERNAL);
    }


    @Test
    public void testAuthenticateExternalBindAsUserValidPassword() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(AUTHENTICATION_EXTERNAL);
        JNDIRealm realm = buildBindRealm(dirContext);

        // WHEN
        Principal principal = realm.authenticate(USER, PASSWORD);

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertTrue(principal instanceof GenericPrincipal);
        Assert.assertEquals(USER, principal.getName());
        assertEnvironmentRestored(dirContext, AUTHENTICATION_EXTERNAL);
    }


    @Test
    public void testBindAsUserExternalInvalidPassword() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(AUTHENTICATION_EXTERNAL);
        JNDIRealm realm = buildBindRealm(dirContext);
        JNDIRealm.User user = new JNDIRealm.User(USER, USER_DN, null, null, null);

        // WHEN
        boolean validated = realm.bindAsUser(dirContext, user, "wrong-password");

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertFalse(validated);
        assertEnvironmentRestored(dirContext, AUTHENTICATION_EXTERNAL);
    }


    /*
     * With authentication="none" the JNDI LDAP provider performs an anonymous
     * bind that ignores the configured principal and credentials so the bind
     * as the user must not use it.
     */
    @Test
    public void testAuthenticateNoneBindAsUserInvalidPassword() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(AUTHENTICATION_NONE);
        JNDIRealm realm = buildBindRealm(dirContext);

        // WHEN
        Principal principal = realm.authenticate(USER, "wrong-password");

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertNull(principal);
        assertEnvironmentRestored(dirContext, AUTHENTICATION_NONE);
    }


    @Test
    public void testBindAsUserNoAuthenticationConfigured() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(null);
        JNDIRealm realm = buildBindRealm(dirContext);
        JNDIRealm.User user = new JNDIRealm.User(USER, USER_DN, null, null, null);

        // WHEN
        boolean invalid = realm.bindAsUser(dirContext, user, "wrong-password");
        boolean valid = realm.bindAsUser(dirContext, user, PASSWORD);

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertFalse(invalid);
        Assert.assertTrue(valid);
        assertEnvironmentRestored(dirContext, null);
    }


    /*
     * CVE-2021-30640: The user name must be filter escaped before it is
     * inserted into the userSearch filter. Otherwise a variation of a valid
     * user name (here using a wildcard) authenticates as that user under a
     * different name, bypassing protections such as the LockOutRealm.
     */
    @Test
    public void testUserSearchWildcardUserName() throws Exception {
        // GIVEN
        TesterLdapDirContext dirContext = buildLdapDirContext();
        JNDIRealm realm = buildLdapRealm(dirContext);
        realm.setUserBase(LDAP_PEOPLE);
        realm.setUserSearch("(cn={0})");
        realm.setUserPassword(LDAP_PASSWORD_ATTR);

        // WHEN
        Principal principal = realm.authenticate("adm*", LDAP_PASSWORD);

        // THEN
        Assert.assertNull(principal);
        Assert.assertEquals("(cn=adm\\2a)", dirContext.getLastFilter());
    }


    @Test
    public void testUserSearchFilterInjectionUserName() throws Exception {
        // GIVEN
        TesterLdapDirContext dirContext = buildLdapDirContext();
        JNDIRealm realm = buildLdapRealm(dirContext);
        realm.setUserBase(LDAP_PEOPLE);
        realm.setUserSearch("(cn={0})");
        realm.setUserPassword(LDAP_PASSWORD_ATTR);

        // WHEN
        Principal principal = realm.authenticate("admin)(cn=*", LDAP_PASSWORD);

        // THEN
        Assert.assertEquals("(cn=admin\\29\\28cn=\\2a)", dirContext.getLastFilter());
        Assert.assertNull(principal);
    }


    @Test
    public void testUserSearchValidUserName() throws Exception {
        // GIVEN
        TesterLdapDirContext dirContext = buildLdapDirContext();
        JNDIRealm realm = buildLdapRealm(dirContext);
        realm.setUserBase(LDAP_PEOPLE);
        realm.setUserSearch("(cn={0})");
        realm.setUserPassword(LDAP_PASSWORD_ATTR);

        // WHEN
        Principal principal = realm.authenticate("admin", LDAP_PASSWORD);

        // THEN
        Assert.assertEquals("(cn=admin)", dirContext.getLastFilter());
        Assert.assertTrue(principal instanceof GenericPrincipal);
        Assert.assertEquals("admin", principal.getName());
    }


    /*
     * CVE-2021-30640: The user name must be attribute value escaped before it
     * is inserted into the userPattern. Otherwise a variation of a valid user
     * name (here using an escape sequence that the directory decodes to the
     * same DN) authenticates as that user under a different name.
     */
    @Test
    public void testUserPatternEscapedUserName() throws Exception {
        // GIVEN
        TesterLdapDirContext dirContext = buildLdapDirContext();
        JNDIRealm realm = buildLdapRealm(dirContext);
        realm.setUserPattern("cn={0}," + LDAP_PEOPLE);

        // WHEN
        Principal principal = realm.authenticate("\\61dmin", LDAP_PASSWORD);

        // THEN
        Assert.assertNull(principal);
        Assert.assertEquals("cn=\\5C61dmin," + LDAP_PEOPLE, dirContext.getLastBindPrincipal());
    }


    @Test
    public void testUserPatternSpecialCharacterUserName() throws Exception {
        // GIVEN
        TesterLdapDirContext dirContext = buildLdapDirContext();
        JNDIRealm realm = buildLdapRealm(dirContext);
        realm.setUserPattern("cn={0}," + LDAP_PEOPLE);

        // WHEN
        Principal principal = realm.authenticate("t;", LDAP_PASSWORD);

        // THEN
        Assert.assertTrue(principal instanceof GenericPrincipal);
        Assert.assertEquals("t;", principal.getName());
        Assert.assertEquals("cn=t\\3B," + LDAP_PEOPLE, dirContext.getLastBindPrincipal());
    }


    /*
     * CVE-2021-30640: The user name ({1}) must be escaped before it is
     * inserted into the roleSearch filter.
     */
    @Test
    public void testRoleSearchUserNameWildcard() throws Exception {
        // GIVEN
        TesterLdapDirContext dirContext = buildLdapDirContext();
        JNDIRealm realm = buildLdapRealm(dirContext);
        realm.setRoleBase(LDAP_GROUPS);
        realm.setRoleName("cn");
        realm.setRoleSearch("(memberUid={1})");
        JNDIRealm.User user = new JNDIRealm.User("*", "cn=bob," + LDAP_PEOPLE, null, null, null);

        // WHEN
        List<String> roles = realm.getRoles(dirContext, user);

        // THEN
        Assert.assertEquals(Collections.<String>emptyList(), roles);
        Assert.assertEquals("(memberUid=\\2a)", dirContext.getLastFilter());
    }


    /*
     * CVE-2021-30640: The value of the userRoleAttribute ({2}) must be escaped
     * before it is inserted into the roleSearch filter.
     */
    @Test
    public void testRoleSearchUserRoleIdWildcard() throws Exception {
        // GIVEN
        TesterLdapDirContext dirContext = buildLdapDirContext();
        JNDIRealm realm = buildLdapRealm(dirContext);
        realm.setRoleBase(LDAP_GROUPS);
        realm.setRoleName("cn");
        realm.setRoleSearch("(memberUid={2})");
        JNDIRealm.User user = new JNDIRealm.User("bob", "cn=bob," + LDAP_PEOPLE, null, null, "*");

        // WHEN
        List<String> roles = realm.getRoles(dirContext, user);

        // THEN
        Assert.assertEquals(Collections.<String>emptyList(), roles);
        Assert.assertEquals("(memberUid=\\2a)", dirContext.getLastFilter());
    }


    @Test
    public void testRoleSearchValidUser() throws Exception {
        // GIVEN
        TesterLdapDirContext dirContext = buildLdapDirContext();
        JNDIRealm realm = buildLdapRealm(dirContext);
        realm.setRoleBase(LDAP_GROUPS);
        realm.setRoleName("cn");
        realm.setRoleSearch("(memberUid={1})");
        JNDIRealm.User user = new JNDIRealm.User("bob", "cn=bob," + LDAP_PEOPLE, null, null, null);

        // WHEN
        List<String> roles = realm.getRoles(dirContext, user);

        // THEN
        Assert.assertEquals("(memberUid=bob)", dirContext.getLastFilter());
        Assert.assertEquals(Collections.singletonList("dev*"), roles);
    }


    /*
     * CVE-2021-30640: The DN of a group found by the role search ({0}) must be
     * filter escaped before it is inserted into the nested roleSearch filter.
     */
    @Test
    public void testNestedRoleSearchGroupDnWildcard() throws Exception {
        // GIVEN
        TesterLdapDirContext dirContext = buildLdapDirContext();
        JNDIRealm realm = buildLdapRealm(dirContext);
        realm.setRoleBase(LDAP_GROUPS);
        realm.setRoleName("cn");
        realm.setRoleSearch("(member={0})");
        realm.setRoleNested(true);
        JNDIRealm.User user = new JNDIRealm.User("bob", "cn=bob," + LDAP_PEOPLE, null, null, null);

        // WHEN
        List<String> roles = realm.getRoles(dirContext, user);

        // THEN
        Assert.assertEquals(Collections.singletonList("dev*"), roles);
        Assert.assertTrue(dirContext.getFilters().contains("(member=cn=dev\\2a," + LDAP_GROUPS + ")"));
    }


    /*
     * CVE-2021-30640: The name of a group found by the role search ({1} and
     * {2}) must be escaped before it is inserted into the nested roleSearch
     * filter.
     */
    @Test
    public void testNestedRoleSearchGroupNameWildcard() throws Exception {
        // GIVEN
        TesterLdapDirContext dirContext = buildLdapDirContext();
        JNDIRealm realm = buildLdapRealm(dirContext);
        realm.setRoleBase(LDAP_GROUPS);
        realm.setRoleName("cn");
        realm.setRoleSearch("(memberUid={1})");
        realm.setRoleNested(true);
        JNDIRealm.User user = new JNDIRealm.User("bob", "cn=bob," + LDAP_PEOPLE, null, null, null);

        // WHEN
        List<String> roles = realm.getRoles(dirContext, user);

        // THEN
        Assert.assertEquals(Collections.singletonList("dev*"), roles);
        Assert.assertTrue(dirContext.getFilters().contains("(memberUid=dev\\2a)"));
    }


    private TesterLdapDirContext buildLdapDirContext() throws NamingException {
        TesterLdapDirContext dirContext = new TesterLdapDirContext();
        dirContext.addEntry("cn=admin," + LDAP_PEOPLE, LDAP_PASSWORD, "cn", "admin");
        dirContext.addEntry("cn=bob," + LDAP_PEOPLE, LDAP_PASSWORD, "cn", "bob");
        dirContext.addEntry("cn=t\\;," + LDAP_PEOPLE, LDAP_PASSWORD, "cn", "t;");
        // bob is a member of dev*
        dirContext.addEntry("cn=dev*," + LDAP_GROUPS, null,
                "cn", "dev*", "memberUid", "bob", "member", "cn=bob," + LDAP_PEOPLE);
        // A group of developers, nested in admin, that bob is not a member of
        dirContext.addEntry("cn=devops," + LDAP_GROUPS, null,
                "cn", "devops", "memberUid", "alice");
        dirContext.addEntry("cn=admins," + LDAP_GROUPS, null,
                "cn", "admins", "memberUid", "admin", "memberUid", "devops",
                "member", "cn=admin," + LDAP_PEOPLE, "member", "cn=devops," + LDAP_GROUPS);
        return dirContext;
    }


    private JNDIRealm buildLdapRealm(TesterLdapDirContext dirContext) throws LifecycleException {
        Context context = new TesterContext();
        JNDIRealm realm = new JNDIRealm();
        realm.setContainer(context);

        // Usually everything is created in create() but that's not the case here
        realm.context = dirContext;

        realm.start();

        return realm;
    }


    private JNDIRealm buildBindRealm(TesterBindDirContext dirContext) throws LifecycleException {
        Context context = new TesterContext();
        JNDIRealm realm = new JNDIRealm();
        realm.setContainer(context);
        realm.setAuthentication(dirContext.getConfiguredAuthentication());
        realm.setUserPattern(USER_PATTERN);

        // Usually everything is created in create() but that's not the case here
        realm.context = dirContext;

        realm.start();

        return realm;
    }


    private void assertEnvironmentRestored(TesterBindDirContext dirContext, String expectedAuthentication)
            throws NamingException {
        Hashtable<?,?> environment = dirContext.getEnvironment();
        if (expectedAuthentication == null) {
            Assert.assertFalse(environment.containsKey(javax.naming.Context.SECURITY_AUTHENTICATION));
        } else {
            Assert.assertEquals(expectedAuthentication, environment.get(javax.naming.Context.SECURITY_AUTHENTICATION));
        }
        Assert.assertFalse(environment.containsKey(javax.naming.Context.SECURITY_PRINCIPAL));
        Assert.assertFalse(environment.containsKey(javax.naming.Context.SECURITY_CREDENTIALS));
    }


    private JNDIRealm buildRealm(String password) throws javax.naming.NamingException,
            NoSuchFieldException, IllegalAccessException, LifecycleException {
        Context context = new TesterContext();
        JNDIRealm realm = new JNDIRealm();
        realm.setContainer(context);
        realm.setUserSearch("");

        Field field = JNDIRealm.class.getDeclaredField("context");
        field.setAccessible(true);
        field.set(realm, mockDirContext(mockSearchResults(password)));

        realm.start();

        return realm;
    }

    private MessageDigestCredentialHandler buildCredentialHandler()
            throws NoSuchAlgorithmException {
        MessageDigestCredentialHandler credentialHandler = new MessageDigestCredentialHandler();
        credentialHandler.setAlgorithm(ALGORITHM);
        return credentialHandler;
    }

    private NamingEnumeration<SearchResult> mockSearchResults(String password)
            throws NamingException {
        @SuppressWarnings("unchecked")
        NamingEnumeration<SearchResult> searchResults =
        EasyMock.createNiceMock(NamingEnumeration.class);
        EasyMock.expect(Boolean.valueOf(searchResults.hasMore()))
                .andReturn(Boolean.TRUE)
                .andReturn(Boolean.FALSE)
                .andReturn(Boolean.TRUE)
                .andReturn(Boolean.FALSE);
        EasyMock.expect(searchResults.next())
                .andReturn(new SearchResult("ANY RESULT", "",
                        new BasicAttributes(USER_PASSWORD_ATTR, password)))
                .times(2);
        EasyMock.replay(searchResults);
        return searchResults;
    }

    private DirContext mockDirContext(NamingEnumeration<SearchResult> namingEnumeration)
            throws NamingException {
        DirContext dirContext = EasyMock.createNiceMock(InitialDirContext.class);
        EasyMock.expect(dirContext.search(EasyMock.anyString(), EasyMock.anyString(),
                        EasyMock.anyObject(SearchControls.class)))
                .andReturn(namingEnumeration)
                .times(2);
        EasyMock.expect(dirContext.getNameParser(""))
                .andReturn(new NameParserImpl()).times(2);
        EasyMock.expect(dirContext.getNameInNamespace())
                .andReturn("ANY NAME")
                .times(2);
        EasyMock.replay(dirContext);
        return dirContext;
    }

    private String ha1() {
        String a1 = USER + ":" + REALM + ":" + PASSWORD;
        return MD5Encoder.encode(md5Helper.digest(a1.getBytes()));
    }


    /*
     * Simulates the bind performed by the JNDI LDAP provider. Only a simple
     * bind (the provider's default when no mechanism is configured and a
     * principal is present) validates the configured principal and
     * credentials. Any other mechanism - a SASL mechanism such as GSSAPI
     * (Kerberos credentials of the server) or EXTERNAL (TLS client certificate
     * of the server), or "none" (anonymous bind) - ignores the configured
     * principal and credentials, so it always succeeds.
     */
    private static class TesterBindDirContext extends InitialDirContext {

        private final Hashtable<String,Object> environment = new Hashtable<>();
        private final String configuredAuthentication;
        private volatile boolean bound = false;
        private volatile Object bindAuthentication = null;

        TesterBindDirContext(String configuredAuthentication) throws NamingException {
            super(true);
            this.configuredAuthentication = configuredAuthentication;
            // As configured by JNDIRealm.getDirectoryContextEnvironment()
            if (configuredAuthentication != null) {
                environment.put(javax.naming.Context.SECURITY_AUTHENTICATION, configuredAuthentication);
            }
        }

        public String getConfiguredAuthentication() {
            return configuredAuthentication;
        }

        public boolean isBound() {
            return bound;
        }

        public Object getBindAuthentication() {
            return bindAuthentication;
        }

        @Override
        public Hashtable<?,?> getEnvironment() {
            return new Hashtable<>(environment);
        }

        @Override
        public Object addToEnvironment(String propName, Object propVal) {
            return environment.put(propName, propVal);
        }

        @Override
        public Object removeFromEnvironment(String propName) {
            return environment.remove(propName);
        }

        @Override
        public Attributes getAttributes(String name, String[] attrIds) throws NamingException {
            bound = true;
            bindAuthentication = environment.get(javax.naming.Context.SECURITY_AUTHENTICATION);
            if (bindAuthentication == null || AUTHENTICATION_SIMPLE.equalsIgnoreCase(bindAuthentication.toString())) {
                if (!USER_DN.equals(environment.get(javax.naming.Context.SECURITY_PRINCIPAL)) ||
                        !PASSWORD.equals(environment.get(javax.naming.Context.SECURITY_CREDENTIALS))) {
                    throw new AuthenticationException("[LDAP: error code 49 - Invalid Credentials]");
                }
            }
            return new BasicAttributes(true);
        }

        @Override
        public void close() {
            // NO-OP
        }
    }


    /*
     * Minimal in-memory directory. It evaluates simple "(attr=value)" search
     * filters as a directory server would (an unescaped '*' is a wildcard and
     * \XX is an escaped character) and, when binding, decodes escape sequences
     * in the DN of the principal as a directory server would so variations of
     * the same DN are treated as the same entry.
     */
    private static class TesterLdapDirContext extends InitialDirContext {

        private static final String DN_SPECIAL_CHARS = ",+\"\\<>;=# ";

        private final Hashtable<String,Object> environment = new Hashtable<>();
        private final Map<String,String> entryNames = new LinkedHashMap<>();
        private final Map<String,Attributes> entryAttributes = new LinkedHashMap<>();
        private final Map<String,String> entryPasswords = new LinkedHashMap<>();
        private final List<String> filters = new ArrayList<>();
        private volatile String lastBindPrincipal = null;

        TesterLdapDirContext() throws NamingException {
            super(true);
        }

        void addEntry(String dn, String password, String... attributes) {
            String normalizedDn = normalize(dn);
            BasicAttributes attrs = new BasicAttributes(true);
            for (int i = 0; i < attributes.length; i += 2) {
                Attribute attr = attrs.get(attributes[i]);
                if (attr == null) {
                    attrs.put(attributes[i], attributes[i + 1]);
                } else {
                    attr.add(attributes[i + 1]);
                }
            }
            if (password != null) {
                attrs.put(LDAP_PASSWORD_ATTR, password);
                entryPasswords.put(normalizedDn, password);
            }
            entryNames.put(normalizedDn, dn);
            entryAttributes.put(normalizedDn, attrs);
        }

        public List<String> getFilters() {
            return filters;
        }

        public String getLastFilter() {
            if (filters.isEmpty()) {
                return null;
            }
            return filters.get(filters.size() - 1);
        }

        public String getLastBindPrincipal() {
            return lastBindPrincipal;
        }

        @Override
        public Hashtable<?,?> getEnvironment() {
            return new Hashtable<>(environment);
        }

        @Override
        public Object addToEnvironment(String propName, Object propVal) {
            return environment.put(propName, propVal);
        }

        @Override
        public Object removeFromEnvironment(String propName) {
            return environment.remove(propName);
        }

        @Override
        public String getNameInNamespace() {
            return "";
        }

        @Override
        public NameParser getNameParser(String name) {
            return new NameParser() {
                @Override
                public Name parse(String dn) throws NamingException {
                    return new LdapName(dn);
                }
            };
        }

        @Override
        public Attributes getAttributes(String name, String[] attrIds) throws NamingException {
            if (name.length() > 0) {
                Attributes attrs = entryAttributes.get(normalize(name));
                if (attrs == null) {
                    throw new NameNotFoundException(name);
                }
                return attrs;
            }
            // Bind as the configured principal
            Object principal = environment.get(javax.naming.Context.SECURITY_PRINCIPAL);
            lastBindPrincipal = principal == null ? null : principal.toString();
            String password = lastBindPrincipal == null ? null : entryPasswords.get(normalize(lastBindPrincipal));
            if (password == null ||
                    !password.equals(environment.get(javax.naming.Context.SECURITY_CREDENTIALS))) {
                throw new AuthenticationException("[LDAP: error code 49 - Invalid Credentials]");
            }
            return new BasicAttributes(true);
        }

        @Override
        public NamingEnumeration<SearchResult> search(String name, String filter, SearchControls cons)
                throws NamingException {
            filters.add(filter);
            Pattern pattern = null;
            String attrId = null;
            if (filter.length() > 2 && filter.charAt(0) == '(' && filter.charAt(filter.length() - 1) == ')') {
                String inner = filter.substring(1, filter.length() - 1);
                int equals = inner.indexOf('=');
                if (equals > 0 && inner.indexOf('(') == -1 && inner.indexOf(')') == -1) {
                    attrId = inner.substring(0, equals);
                    pattern = toPattern(inner.substring(equals + 1));
                }
            }
            if (pattern == null) {
                throw new InvalidSearchFilterException(filter);
            }

            String suffix = "," + normalize(name);
            List<SearchResult> results = new ArrayList<>();
            for (Map.Entry<String,Attributes> entry : entryAttributes.entrySet()) {
                if (!entry.getKey().endsWith(suffix)) {
                    continue;
                }
                Attribute attr = entry.getValue().get(attrId);
                if (attr == null) {
                    continue;
                }
                NamingEnumeration<?> values = attr.getAll();
                while (values.hasMore()) {
                    if (pattern.matcher(values.next().toString()).matches()) {
                        String dn = entryNames.get(entry.getKey());
                        String relativeName = dn.substring(0, dn.length() - name.length() - 1);
                        results.add(new SearchResult(relativeName, null, entry.getValue()));
                        break;
                    }
                }
            }
            return new TesterNamingEnumeration(results.iterator());
        }

        @Override
        public void close() {
            // NO-OP
        }

        private static Pattern toPattern(String assertion) throws NamingException {
            StringBuilder regex = new StringBuilder();
            for (int i = 0; i < assertion.length(); i++) {
                char c = assertion.charAt(i);
                if (c == '*') {
                    regex.append(".*");
                } else if (c == '\\') {
                    if (i + 2 >= assertion.length()) {
                        throw new InvalidSearchFilterException(assertion);
                    }
                    char decoded = (char) Integer.parseInt(assertion.substring(i + 1, i + 3), 16);
                    regex.append(Pattern.quote(String.valueOf(decoded)));
                    i += 2;
                } else {
                    regex.append(Pattern.quote(String.valueOf(c)));
                }
            }
            return Pattern.compile(regex.toString(), Pattern.CASE_INSENSITIVE);
        }

        private static String normalize(String dn) {
            StringBuilder result = new StringBuilder();
            for (int i = 0; i < dn.length(); i++) {
                char c = dn.charAt(i);
                if (c == '\\' && i + 1 < dn.length()) {
                    char decoded;
                    if (i + 2 < dn.length() && Character.digit(dn.charAt(i + 1), 16) != -1 &&
                            Character.digit(dn.charAt(i + 2), 16) != -1) {
                        decoded = (char) Integer.parseInt(dn.substring(i + 1, i + 3), 16);
                        i += 2;
                    } else {
                        decoded = dn.charAt(i + 1);
                        i++;
                    }
                    if (DN_SPECIAL_CHARS.indexOf(decoded) == -1) {
                        result.append(decoded);
                    } else {
                        String hex = Integer.toHexString(decoded).toUpperCase(Locale.ENGLISH);
                        result.append('\\');
                        if (hex.length() == 1) {
                            result.append('0');
                        }
                        result.append(hex);
                    }
                } else {
                    result.append(c);
                }
            }
            return result.toString();
        }
    }


    private static class TesterNamingEnumeration implements NamingEnumeration<SearchResult> {

        private final Iterator<SearchResult> iterator;

        TesterNamingEnumeration(Iterator<SearchResult> iterator) {
            this.iterator = iterator;
        }

        @Override
        public boolean hasMoreElements() {
            return iterator.hasNext();
        }

        @Override
        public SearchResult nextElement() {
            return iterator.next();
        }

        @Override
        public SearchResult next() {
            return iterator.next();
        }

        @Override
        public boolean hasMore() {
            return iterator.hasNext();
        }

        @Override
        public void close() {
            // NO-OP
        }
    }
}
