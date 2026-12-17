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

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;

@RunWith(Parameterized.class)
public class TestJNDIRealmFilterEscape {

    @Parameterized.Parameters(name = "{index}: in[{0}], out[{1}]")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();

        // No escaping required
        parameterSets.add(new String[] { "none", "none" });
        parameterSets.add(new String[] { "", "" });
        parameterSets.add(new String[] { null, null });
        // Characters with special meaning in a search filter (RFC 4515)
        // Each appearing at the beginning, middle and end
        parameterSets.add(new String[] { "*test", "\\2atest" });
        parameterSets.add(new String[] { "te*st", "te\\2ast" });
        parameterSets.add(new String[] { "test*", "test\\2a" });
        parameterSets.add(new String[] { "(test", "\\28test" });
        parameterSets.add(new String[] { "te(st", "te\\28st" });
        parameterSets.add(new String[] { "test(", "test\\28" });
        parameterSets.add(new String[] { ")test", "\\29test" });
        parameterSets.add(new String[] { "te)st", "te\\29st" });
        parameterSets.add(new String[] { "test)", "test\\29" });
        parameterSets.add(new String[] { "\\test", "\\5ctest" });
        parameterSets.add(new String[] { "te\\st", "te\\5cst" });
        parameterSets.add(new String[] { "test\\", "test\\5c" });
        parameterSets.add(new String[] { "\u0000test", "\\00test" });
        parameterSets.add(new String[] { "te\u0000st", "te\\00st" });
        parameterSets.add(new String[] { "test\u0000", "test\\00" });
        // Characters with special meaning in an attribute value are not
        // special in a filter
        parameterSets.add(new String[] { "t;e,s+t=", "t;e,s+t=" });
        // Filter injection attempts
        parameterSets.add(new String[] { "*", "\\2a" });
        parameterSets.add(new String[] { "x)(cn=*", "x\\29\\28cn=\\2a" });
        parameterSets.add(new String[] { "*)(|(objectClass=*)",
                "\\2a\\29\\28|\\28objectClass=\\2a\\29" });
        // Already escaped input is escaped again
        parameterSets.add(new String[] { "\\2a", "\\5c2a" });

        return parameterSets;
    }


    @Parameter(0)
    public String in;
    @Parameter(1)
    public String out;

    private JNDIRealm realm = new JNDIRealm();

    @Test
    public void testFilterEscaping() throws Exception {
        String result = realm.doFilterEscaping(in);
        Assert.assertEquals(out, result);
    }


    @Test
    public void testRFC2254Encoding() throws Exception {
        String result = realm.doRFC2254Encoding(in);
        Assert.assertEquals(out, result);
    }
}
