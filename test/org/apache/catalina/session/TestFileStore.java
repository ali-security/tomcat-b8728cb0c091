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
package org.apache.catalina.session;

import java.io.File;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Host;
import org.apache.catalina.Session;
import org.apache.catalina.startup.LoggingBaseTest;
import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.unittest.TesterHost;

/**
 * Tests that the {@link FileStore} only reads, writes and deletes session
 * persistence files located inside the configured storage directory
 * (CVE-2020-9484).
 */
public class TestFileStore extends LoggingBaseTest {

    private static final String FILE_EXT = ".session";

    private PersistentManager manager;
    private File storageDir;
    private FileStore store;


    @Override
    @Before
    public void setUp() throws Exception {
        super.setUp();

        storageDir = new File(getTemporaryDirectory(), "store");
        manager = createManager();
        store = createStore(manager, storageDir);
    }


    @Test
    public void testSaveAndLoadValidId() throws Exception {
        saveSession(store, manager, "valid");

        Assert.assertTrue(new File(storageDir, "valid" + FILE_EXT).isFile());

        Session session = store.load("valid");
        Assert.assertNotNull(session);
        Assert.assertEquals("valid", session.getIdInternal());
    }


    /*
     * A session ID that uses ../ to point at a file outside of the storage
     * directory must not result in that file being deserialized.
     */
    @Test
    public void testLoadPathTraversal() throws Exception {
        File outsideDir = getTemporaryDirectory();
        writeOutsideSession(outsideDir, "evil");

        Assert.assertNull(store.load("../evil"));
    }


    /*
     * A sibling directory whose name starts with the name of the storage
     * directory must not be treated as being inside the storage directory.
     */
    @Test
    public void testLoadPathTraversalSiblingDirectoryPrefix() throws Exception {
        File siblingDir = new File(getTemporaryDirectory(), "store-evil");
        writeOutsideSession(siblingDir, "evil");

        Assert.assertNull(store.load("../store-evil/evil"));
    }


    @Test
    public void testSavePathTraversal() throws Exception {
        saveSession(store, manager, "../evil");

        Assert.assertFalse(new File(getTemporaryDirectory(), "evil" + FILE_EXT).exists());
    }


    @Test
    public void testSavePathTraversalSiblingDirectoryPrefix() throws Exception {
        File siblingDir = new File(getTemporaryDirectory(), "store-evil");
        Assert.assertTrue(siblingDir.mkdirs());

        saveSession(store, manager, "../store-evil/evil");

        Assert.assertFalse(new File(siblingDir, "evil" + FILE_EXT).exists());
    }


    @Test
    public void testRemovePathTraversal() throws Exception {
        File outsideDir = getTemporaryDirectory();
        File outsideFile = writeOutsideSession(outsideDir, "evil");

        store.remove("../evil");

        Assert.assertTrue(outsideFile.isFile());
    }


    @Test
    public void testRemovePathTraversalSiblingDirectoryPrefix() throws Exception {
        File siblingDir = new File(getTemporaryDirectory(), "store-evil");
        File outsideFile = writeOutsideSession(siblingDir, "evil");

        store.remove("../store-evil/evil");

        Assert.assertTrue(outsideFile.isFile());
    }


    /*
     * Writes a valid serialized session, as an attacker able to upload a file
     * could, to the given directory outside of the storage directory.
     */
    private File writeOutsideSession(File dir, String id) throws Exception {
        PersistentManager otherManager = createManager();
        FileStore otherStore = createStore(otherManager, dir);
        saveSession(otherStore, otherManager, id);

        File result = new File(dir, id + FILE_EXT);
        Assert.assertTrue(result.isFile());
        return result;
    }


    private static void saveSession(FileStore fileStore, PersistentManager persistentManager,
            String id) throws Exception {
        StandardSession session = (StandardSession) persistentManager.createEmptySession();
        session.setValid(true);
        session.setId(id, false);
        fileStore.save(session);
    }


    private static PersistentManager createManager() {
        PersistentManager result = new PersistentManager();
        Host host = new TesterHost();
        Context context = new TesterContext();
        context.setParent(host);
        result.setContext(context);
        return result;
    }


    private static FileStore createStore(PersistentManager persistentManager, File dir) {
        FileStore result = new FileStore();
        result.setDirectory(dir.getAbsolutePath());
        persistentManager.setStore(result);
        return result;
    }
}
