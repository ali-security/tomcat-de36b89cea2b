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
package org.apache.tomcat.util.net;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.Channel;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.tomcat.util.res.StringManager;

/**
 * Tests that a client is not able to make the server queue an unlimited amount of TLS handshake data by repeatedly
 * triggering a NEED_WRAP during unwrap without ever giving the server the opportunity to write that data.
 */
public class TestSecureNioChannel {

    private static final StringManager sm = StringManager.getManager(SecureNioChannel.class);

    private ServerSocketChannel listener;
    private SocketChannel client;
    private SocketChannel server;

    private TesterHandshakeSSLEngine engine;
    private SecureNioChannel channel;


    @Before
    public void setUp() throws Exception {
        listener = ServerSocketChannel.open();
        listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
        client = SocketChannel.open(listener.getLocalAddress());
        server = listener.accept();
        server.configureBlocking(false);

        channel = new SecureNioChannel(new SocketBufferHandler(1024, 1024, false), new NioEndpoint());
        channel.reset(server, null);

        engine = new TesterHandshakeSSLEngine();
        channel.sslEngine = engine;
        channel.handshakeComplete = true;
    }


    @After
    public void tearDown() {
        closeQuietly(server);
        closeQuietly(client);
        closeQuietly(listener);
    }


    /**
     * The server still has handshake data waiting to be written to the client. A second request to wrap handshake
     * data has to be refused rather than silently queued.
     */
    @Test
    public void testRepeatedHandshakeWrapRequestIsRefused() throws Exception {
        setPendingOutboundData();
        ByteBuffer dst = ByteBuffer.allocate(1024);

        // Nothing can be written to the client so the request is noted...
        Assert.assertEquals(0, channel.read(dst));
        Assert.assertEquals(0, engine.getWrapCount());

        // ...and a second request without any progress terminates the connection
        try {
            channel.read(dst);
            Assert.fail("Repeated request to wrap handshake data was not refused");
        } catch (IOException ioe) {
            assertHandshakeWrapPending(ioe);
        }
    }


    /**
     * As above but for the scattering read used when the connection is processing multiple buffers.
     */
    @Test
    public void testRepeatedHandshakeWrapRequestIsRefusedScatteringRead() throws Exception {
        setPendingOutboundData();
        ByteBuffer[] dsts = new ByteBuffer[] { ByteBuffer.allocate(1024) };

        Assert.assertEquals(0, channel.read(dsts, 0, 1));
        Assert.assertEquals(0, engine.getWrapCount());

        try {
            channel.read(dsts, 0, 1);
            Assert.fail("Repeated request to wrap handshake data was not refused");
        } catch (IOException ioe) {
            assertHandshakeWrapPending(ioe);
        }
    }


    /**
     * When there is no handshake data waiting to be written the requested data is wrapped immediately, so a client
     * that keeps the connection making progress is never refused.
     */
    @Test
    public void testHandshakeWrapPerformedWhenOutboundBufferIsEmpty() throws Exception {
        ByteBuffer dst = ByteBuffer.allocate(1024);

        for (int i = 1; i < 200; i++) {
            clearOutboundData();
            Assert.assertEquals(0, channel.read(dst));
            Assert.assertEquals(i, engine.getWrapCount());
        }
    }


    /**
     * Once the pending data has been written to the client - which includes any handshake data - a further request to
     * wrap handshake data is legitimate and must not be refused.
     */
    @Test
    public void testPendingHandshakeWrapIsClearedByWrite() throws Exception {
        setPendingOutboundData();
        ByteBuffer dst = ByteBuffer.allocate(1024);

        // Note the request to wrap handshake data
        Assert.assertEquals(0, channel.read(dst));

        // Writing to the client includes any handshake data the engine wanted to send
        ByteBuffer src = ByteBuffer.wrap(new byte[16]);
        Assert.assertEquals(16, channel.write(src));

        // Therefore the next request is not a repeat and has to be accepted
        setPendingOutboundData();
        Assert.assertEquals(0, channel.read(dst));

        // But the one after that is a repeat
        try {
            channel.read(dst);
            Assert.fail("Repeated request to wrap handshake data was not refused");
        } catch (IOException ioe) {
            assertHandshakeWrapPending(ioe);
        }
    }


    /**
     * As above but for the gathering write used when the connection is writing multiple buffers.
     */
    @Test
    public void testPendingHandshakeWrapIsClearedByGatheringWrite() throws Exception {
        setPendingOutboundData();
        ByteBuffer dst = ByteBuffer.allocate(1024);

        // Note the request to wrap handshake data
        Assert.assertEquals(0, channel.read(dst));

        // Writing to the client includes any handshake data the engine wanted to send
        ByteBuffer[] srcs = new ByteBuffer[] { ByteBuffer.wrap(new byte[16]) };
        Assert.assertEquals(16, channel.write(srcs, 0, 1));

        // Therefore the next request is not a repeat and has to be accepted
        setPendingOutboundData();
        Assert.assertEquals(0, channel.read(dst));

        // But the one after that is a repeat
        try {
            channel.read(dst);
            Assert.fail("Repeated request to wrap handshake data was not refused");
        } catch (IOException ioe) {
            assertHandshakeWrapPending(ioe);
        }
    }


    /**
     * The channel is re-used for new connections. A request to wrap handshake data noted for the previous connection
     * must not carry over to the next one.
     */
    @Test
    public void testPendingHandshakeWrapIsClearedByReset() throws Exception {
        setPendingOutboundData();
        ByteBuffer dst = ByteBuffer.allocate(1024);

        // Note the request to wrap handshake data
        Assert.assertEquals(0, channel.read(dst));

        // Re-use the channel
        channel.reset(server, null);
        channel.sslEngine = engine;
        channel.handshakeComplete = true;

        // The first request on the re-used channel is not a repeat and has to be accepted
        setPendingOutboundData();
        Assert.assertEquals(0, channel.read(dst));
    }


    private void assertHandshakeWrapPending(IOException ioe) {
        String expected = sm.getString("channel.nio.ssl.handshakeWrapPending");
        Assert.assertNotNull("Missing string property [channel.nio.ssl.handshakeWrapPending]", expected);
        Assert.assertEquals(expected, ioe.getMessage());
    }


    /**
     * Leaves data in the network output buffer that has not been written to the client.
     */
    private void setPendingOutboundData() {
        channel.netOutBuffer.clear();
        channel.netOutBuffer.put(new byte[4]);
        channel.netOutBuffer.flip();
    }


    /**
     * Leaves the network output buffer with nothing waiting to be written to the client.
     */
    private void clearOutboundData() {
        channel.netOutBuffer.clear();
        channel.netOutBuffer.flip();
    }


    private static void closeQuietly(Channel channel) {
        if (channel != null) {
            try {
                channel.close();
            } catch (IOException ioe) {
                // Ignore
            }
        }
    }
}
