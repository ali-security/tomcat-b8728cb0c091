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
package org.apache.catalina.connector;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

import org.junit.Assert;
import org.junit.Test;

/**
 * Tests the overflow safe arithmetic used by {@link Request} when it calculates
 * the equivalent size of the non-file parts of a multipart request so that the
 * total can be compared with the connector's maxPostSize.
 * <p>
 * FileUpload reports part sizes as a long. Accumulating those sizes in an int
 * allowed a large part to wrap the running total to a small or negative value,
 * bypassing the maxPostSize check. The total is now accumulated as a long and
 * every addition is checked for overflow.
 */
public class TestRequestPostSizeOverflow {

    @Test
    public void testAddExactNormal() throws Exception {
        Assert.assertEquals(5L, addExact(2L, 3L));
        Assert.assertEquals(0L, addExact(0L, 0L));
        Assert.assertEquals(-1L, addExact(1L, -2L));
        Assert.assertEquals(Long.MAX_VALUE, addExact(Long.MAX_VALUE - 1, 1L));
        Assert.assertEquals(Long.MIN_VALUE, addExact(Long.MIN_VALUE + 1, -1L));
    }

    @Test
    public void testAddExactDoesNotWrapAtIntBoundary() throws Exception {
        // An int total would wrap to Integer.MIN_VALUE here
        long result = addExact(Integer.MAX_VALUE, 1L);
        Assert.assertEquals(2147483648L, result);
        Assert.assertTrue(result > Integer.MAX_VALUE);
    }

    @Test
    public void testPostSizeForLargePartExceedsMaxPostSize() throws Exception {
        // Replicate the equivalent size calculation for a single non-file part
        // named "p" with a value of 4GiB + 1 bytes. Accumulated as an int the
        // total wraps to 4 and the part is accepted under the default
        // maxPostSize of 2MiB.
        int maxPostSize = 2 * 1024 * 1024;
        long partSize = 4L * 1024 * 1024 * 1024 + 1;

        int wrapped = 0;
        wrapped += "p".length();
        wrapped++;
        wrapped += partSize;
        wrapped++;
        Assert.assertTrue("int accumulation should wrap", wrapped <= maxPostSize);

        long postSize = 0;
        postSize = addExact(postSize, "p".length());
        postSize = addExact(postSize, 1);
        postSize = addExact(postSize, partSize);
        postSize = addExact(postSize, 1);
        Assert.assertEquals(partSize + 3, postSize);
        Assert.assertTrue(postSize > maxPostSize);
    }

    @Test(expected = ArithmeticException.class)
    public void testAddExactPositiveOverflow() throws Exception {
        addExact(Long.MAX_VALUE, 1L);
    }

    @Test(expected = ArithmeticException.class)
    public void testAddExactNegativeOverflow() throws Exception {
        addExact(Long.MIN_VALUE, -1L);
    }

    @Test(expected = ArithmeticException.class)
    public void testAddExactLargeOperandsOverflow() throws Exception {
        addExact(Long.MAX_VALUE / 2 + 1, Long.MAX_VALUE / 2 + 1);
    }

    private static long addExact(long x, long y) throws Exception {
        Method m = Request.class.getDeclaredMethod("addExact", long.class, long.class);
        m.setAccessible(true);
        try {
            return ((Long) m.invoke(null, Long.valueOf(x), Long.valueOf(y))).longValue();
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException) {
                throw (RuntimeException) cause;
            }
            throw e;
        }
    }
}
