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
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousServerSocketChannel;
import java.nio.channels.AsynchronousSocketChannel;
import java.nio.channels.Channel;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.tomcat.util.res.StringManager;

/**
 * The NIO2 equivalent of {@link TestSecureNioChannel}. A client must not be able to make the server queue an
 * unlimited amount of TLS handshake data by repeatedly triggering a NEED_WRAP during unwrap.
 */
public class TestSecureNio2Channel {

    private static final StringManager sm = StringManager.getManager(SecureNio2Channel.class);

    /*
     * Must match SecureNio2Channel.HANDSHAKE_WRAP_QUEUE_LENGTH_LIMIT
     */
    private static final int HANDSHAKE_WRAP_QUEUE_LENGTH_LIMIT = 100;

    private AsynchronousServerSocketChannel listener;
    private AsynchronousSocketChannel client;
    private AsynchronousSocketChannel server;

    private TesterHandshakeSSLEngine engine;
    private SecureNio2Channel channel;


    @Before
    public void setUp() throws Exception {
        channel = new SecureNio2Channel(new SocketBufferHandler(1024, 1024, false), new Nio2Endpoint());
        engine = new TesterHandshakeSSLEngine();
        channel.sslEngine = engine;
        setHandshakeComplete();
    }


    @After
    public void tearDown() {
        closeQuietly(server);
        closeQuietly(client);
        closeQuietly(listener);
    }


    /**
     * The client keeps triggering a request to wrap handshake data without ever reading the response. The server has
     * to limit the length of the queue of handshake data waiting to be wrapped.
     */
    @Test
    public void testHandshakeWrapQueueIsLimited() throws Exception {
        int reads = readUntilRefused();
        Assert.assertEquals(HANDSHAKE_WRAP_QUEUE_LENGTH_LIMIT, reads);
    }


    /**
     * Data written to the client includes any handshake data the engine wanted to send, so the queue length is reset
     * and a client that keeps the connection making progress is never refused.
     */
    @Test
    public void testHandshakeWrapQueueIsResetByWrite() throws Exception {
        connect();

        for (int i = 0; i < HANDSHAKE_WRAP_QUEUE_LENGTH_LIMIT; i++) {
            Assert.assertEquals(0, read());
        }

        // The pending handshake data is written to the client along with the application data
        channel.netOutBuffer.clear();
        channel.netOutBuffer.flip();
        Assert.assertEquals(16, channel.write(ByteBuffer.wrap(new byte[16])).get().intValue());

        // So the queue starts again from scratch
        int reads = readUntilRefused();
        Assert.assertEquals(HANDSHAKE_WRAP_QUEUE_LENGTH_LIMIT, reads);
    }


    /**
     * The channel is re-used for new connections. The length of the queue for the previous connection must not carry
     * over to the next one.
     */
    @Test
    public void testHandshakeWrapQueueIsResetByReset() throws Exception {
        for (int i = 0; i < HANDSHAKE_WRAP_QUEUE_LENGTH_LIMIT; i++) {
            Assert.assertEquals(0, read());
        }

        // Re-use the channel
        channel.reset(null, null);
        channel.sslEngine = engine;
        setHandshakeComplete();

        // So the queue starts again from scratch
        int reads = readUntilRefused();
        Assert.assertEquals(HANDSHAKE_WRAP_QUEUE_LENGTH_LIMIT, reads);
    }


    private void setHandshakeComplete() throws Exception {
        Field handshakeComplete = SecureNio2Channel.class.getDeclaredField("handshakeComplete");
        handshakeComplete.setAccessible(true);
        handshakeComplete.setBoolean(channel, true);
    }


    private int readUntilRefused() throws Exception {
        int reads = 0;
        while (reads <= HANDSHAKE_WRAP_QUEUE_LENGTH_LIMIT * 10) {
            try {
                Assert.assertEquals(0, read());
            } catch (ExecutionException e) {
                Assert.assertTrue(e.getCause() instanceof IOException);
                String expected = sm.getString("channel.nio.ssl.handshakeWrapQueueTooLong");
                Assert.assertNotNull("Missing string property [channel.nio.ssl.handshakeWrapQueueTooLong]", expected);
                Assert.assertEquals(expected, e.getCause().getMessage());
                return reads;
            }
            reads++;
        }
        Assert.fail("The queue of handshake data to be wrapped was not limited");
        return -1;
    }


    /**
     * Simulates the arrival of a single network packet from the client and unwraps it.
     */
    private int read() throws Exception {
        channel.netInBuffer.clear();
        channel.netInBuffer.put((byte) 0);
        Future<Integer> future = channel.read(ByteBuffer.allocate(1024));
        return future.get().intValue();
    }


    private void connect() throws Exception {
        listener = AsynchronousServerSocketChannel.open();
        listener.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
        Future<AsynchronousSocketChannel> accepted = listener.accept();
        client = AsynchronousSocketChannel.open();
        client.connect(listener.getLocalAddress()).get();
        server = accepted.get();
        channel.sc = server;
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
