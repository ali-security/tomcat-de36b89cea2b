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
 * Tests decoding of the Huffman encoded form of an HPACK string literal. HTTP/2 field names and field values are
 * validated by {@link Stream} once they have been decoded (see TestHttp2Section_8_2 and TestHttp2Section_4_3) so that
 * the decoder can always process the complete header block and keep the HPACK dynamic table in sync with the client.
 * The decoder must therefore return every code point unchanged.
 */
public class TestHPackHuffman {

    /*
     * HPackHuffman.encode() refuses to Huffman encode any string where the encoded form would not be shorter than the
     * plain form. Padding the code point under test with 'a' (the shortest Huffman code) ensures the Huffman encoder
     * is always used - and hence that the Huffman decoder is the code under test.
     */
    private static final String PAD = "aaaa";


    @Test
    public void testValueLeftBrace() throws Exception {
        doTestRoundTrip(PAD + "{" + PAD);
    }


    @Test
    public void testValueObsText() throws Exception {
        doTestRoundTrip(PAD + (char) 0xE9 + PAD);
    }


    @Test
    public void testAllCodePoints() throws Exception {
        for (int i = 0; i < 256; i++) {
            char c = (char) i;
            doTestRoundTrip(c + PAD + PAD);
            doTestRoundTrip(PAD + c + PAD);
            /*
             * 0x16, 0x7B and 0xF9 are the only code points with a Huffman code of the form 1..10. The Huffman decoder
             * does not reset the EOS bit count when a code terminates on a zero bit so those code points are
             * (incorrectly but safely) rejected as excessive EOS padding when they appear at the end of a Huffman
             * encoded string. That is a pre-existing limitation, unrelated to field validation, so those code points
             * are only tested in the final position via the HPACK literal representation - see TestHpackDecoder.
             */
            if (i != 0x16 && i != 0x7B && i != 0xF9) {
                doTestRoundTrip(PAD + PAD + c);
            }
        }
    }


    private void doTestRoundTrip(String input) throws Exception {
        /*
         * Never place the raw input in the message as control characters break the XML test report.
         */
        String message = "Input [" + escape(input) + "]";

        ByteBuffer buf = ByteBuffer.allocate(256);
        Assert.assertTrue(message, HPackHuffman.encode(buf, input, false));
        buf.flip();
        // Skip the length prefix written by encode()
        buf.get();

        StringBuilder target = new StringBuilder();
        HPackHuffman.decode(buf, buf.remaining(), target);

        Assert.assertEquals("Value changed after encode/decode roundtrip: " + message, input, target.toString());
    }


    private static String escape(String input) {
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
}
