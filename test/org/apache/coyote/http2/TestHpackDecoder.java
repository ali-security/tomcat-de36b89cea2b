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

import java.nio.ByteBuffer;

import org.junit.Assert;
import org.junit.Test;

/**
 * Tests decoding of the literal (i.e. not Huffman encoded) form of an HPACK string literal. HTTP/2 field names and
 * field values are validated by {@link Stream} once they have been decoded (see TestHttp2Section_8_2 and
 * TestHttp2Section_4_3) so that the decoder can always process the complete header block and keep the HPACK dynamic
 * table in sync with the client. The decoder must therefore pass every octet to the validation unchanged.
 */
public class TestHpackDecoder {

    private static final String VALID_NAME = "x-test";
    private static final String VALID_VALUE = "x-value";


    @Test
    public void testValid() throws Exception {
        doTest(VALID_NAME, VALID_VALUE);
    }


    @Test
    public void testEmptyValue() throws Exception {
        doTest(VALID_NAME, "");
    }


    /*
     * The bytes of an HPACK string literal are unsigned. Reading them as signed bytes sign extends every code point in
     * the obs-text range (0x80 to 0xFF) to 0xFF80 to 0xFFFF which both corrupts the field value and side-steps any
     * validation that is based on the octet that was actually received.
     */
    @Test
    public void testValueObsTextIsNotSignExtended() throws Exception {
        String value = "x-" + (char) 0xE9 + "-value";
        HeaderCollector collector = decode(VALID_NAME, value);
        Assert.assertEquals(VALID_NAME, collector.name);
        Assert.assertEquals(value, collector.value);
        Assert.assertEquals(0xE9, collector.value.charAt(2));
    }


    @Test
    public void testNameObsTextIsNotSignExtended() throws Exception {
        String name = "x-" + (char) 0xE9 + "-test";
        HeaderCollector collector = decode(name, VALID_VALUE);
        Assert.assertEquals(name, collector.name);
        Assert.assertEquals(0xE9, collector.name.charAt(2));
        Assert.assertEquals(VALID_VALUE, collector.value);
    }


    @Test
    public void testFieldNameAllCodePoints() throws Exception {
        for (int i = 0; i < 256; i++) {
            char c = (char) i;
            doTest(c + "x-test", VALID_VALUE);
            doTest("x-te" + c + "st", VALID_VALUE);
            doTest("x-test" + c, VALID_VALUE);
            doTest(Character.toString(c), VALID_VALUE);
        }
    }


    @Test
    public void testFieldValueAllCodePoints() throws Exception {
        for (int i = 0; i < 256; i++) {
            char c = (char) i;
            doTest(VALID_NAME, c + "x-value");
            doTest(VALID_NAME, "x-va" + c + "lue");
            doTest(VALID_NAME, "x-value" + c);
            doTest(VALID_NAME, Character.toString(c));
        }
    }


    private void doTest(String name, String value) throws Exception {
        /*
         * Never place the raw field name or value in the message as control characters break the XML test report.
         */
        String message = "Field name [" + escape(name) + "], field value [" + escape(value) + "]";

        HeaderCollector collector = decode(name, value);
        Assert.assertTrue(message, name.equals(collector.name));
        Assert.assertTrue(message, value.equals(collector.value));
    }


    private static HeaderCollector decode(String name, String value) throws HpackException {
        HeaderCollector collector = new HeaderCollector();
        HpackDecoder decoder = new HpackDecoder();
        decoder.setHeaderEmitter(collector);
        decoder.decode(buildLiteralHeader(name, value));
        return collector;
    }


    /**
     * Builds a single "Literal Header Field without Indexing - New Name" (RFC 7541, section 6.2.2) where both the field
     * name and the field value use the literal (not Huffman encoded) string representation.
     */
    private static ByteBuffer buildLiteralHeader(String name, String value) {
        ByteBuffer buffer = ByteBuffer.allocate(3 + name.length() + value.length());
        buffer.put((byte) 0x00);
        putStringLiteral(buffer, name);
        putStringLiteral(buffer, value);
        buffer.flip();
        return buffer;
    }


    private static void putStringLiteral(ByteBuffer buffer, String s) {
        // Lengths are always less than 127 here so the 7-bit prefix form is always a single byte with the H bit clear
        Assert.assertTrue(s.length() < 127);
        buffer.put((byte) s.length());
        for (int i = 0; i < s.length(); i++) {
            buffer.put((byte) s.charAt(i));
        }
    }


    private static String escape(String input) {
        if (input == null) {
            return "null";
        }
        StringBuilder result = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c > 31 && c < 127) {
                result.append(c);
            } else {
                result.append(String.format("\\u%04X", Integer.valueOf(c)));
            }
        }
        return result.toString();
    }


    private static class HeaderCollector implements HpackDecoder.HeaderEmitter {

        String name;
        String value;

        @Override
        public void emitHeader(String name, String value) {
            this.name = name;
            this.value = value;
        }

        @Override
        public void setHeaderException(StreamException streamException) {
            // NO-OP
        }

        @Override
        public void validateHeaders() throws StreamException {
            // NO-OP
        }
    }
}
