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

import java.nio.ByteBuffer;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLSession;

/**
 * A minimal {@link SSLEngine} that reproduces the behaviour a malicious client can trigger with TLS 1.3 client
 * initiated re-keying. Every call to unwrap() consumes the network data provided by the client and reports that the
 * engine now needs to wrap handshake data. A client that never reads the response can therefore keep asking the
 * server to queue more handshake data.
 */
class TesterHandshakeSSLEngine extends SSLEngine {

    /*
     * Arbitrary payload used to represent the handshake data the engine wants to send to the client.
     */
    private static final byte[] WRAP_OUTPUT = new byte[8];

    private int unwrapCount = 0;
    private int wrapCount = 0;

    int getUnwrapCount() {
        return unwrapCount;
    }

    int getWrapCount() {
        return wrapCount;
    }

    @Override
    public SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst) {
        wrapCount++;
        int consumed = 0;
        for (int i = offset; i < offset + length; i++) {
            consumed += srcs[i].remaining();
            srcs[i].position(srcs[i].limit());
        }
        int produced = Math.min(WRAP_OUTPUT.length, dst.remaining());
        dst.put(WRAP_OUTPUT, 0, produced);
        return new SSLEngineResult(Status.OK, HandshakeStatus.NOT_HANDSHAKING, consumed, produced);
    }

    @Override
    public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length) {
        unwrapCount++;
        int consumed = src.remaining();
        src.position(src.limit());
        return new SSLEngineResult(Status.OK, HandshakeStatus.NEED_WRAP, consumed, 0);
    }

    @Override
    public Runnable getDelegatedTask() {
        return null;
    }

    @Override
    public void closeInbound() {
        // NO-OP
    }

    @Override
    public boolean isInboundDone() {
        return false;
    }

    @Override
    public void closeOutbound() {
        // NO-OP
    }

    @Override
    public boolean isOutboundDone() {
        return false;
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return new String[0];
    }

    @Override
    public String[] getEnabledCipherSuites() {
        return new String[0];
    }

    @Override
    public void setEnabledCipherSuites(String[] suites) {
        // NO-OP
    }

    @Override
    public String[] getSupportedProtocols() {
        return new String[0];
    }

    @Override
    public String[] getEnabledProtocols() {
        return new String[0];
    }

    @Override
    public void setEnabledProtocols(String[] protocols) {
        // NO-OP
    }

    @Override
    public SSLSession getSession() {
        return null;
    }

    @Override
    public void beginHandshake() {
        // NO-OP
    }

    @Override
    public HandshakeStatus getHandshakeStatus() {
        return HandshakeStatus.NEED_WRAP;
    }

    @Override
    public void setUseClientMode(boolean mode) {
        // NO-OP
    }

    @Override
    public boolean getUseClientMode() {
        return false;
    }

    @Override
    public void setNeedClientAuth(boolean need) {
        // NO-OP
    }

    @Override
    public boolean getNeedClientAuth() {
        return false;
    }

    @Override
    public void setWantClientAuth(boolean want) {
        // NO-OP
    }

    @Override
    public boolean getWantClientAuth() {
        return false;
    }

    @Override
    public void setEnableSessionCreation(boolean flag) {
        // NO-OP
    }

    @Override
    public boolean getEnableSessionCreation() {
        return false;
    }
}
