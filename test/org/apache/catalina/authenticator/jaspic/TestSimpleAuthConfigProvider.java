/**
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.catalina.authenticator.jaspic;

import javax.security.auth.callback.CallbackHandler;

import jakarta.security.auth.message.config.ServerAuthConfig;

import org.junit.Assert;
import org.junit.Test;

/*
 * Seal Security: test for CVE-2026-75973. A single SimpleAuthConfigProvider
 * may serve several web applications (e.g. registered with a null application
 * context). It must not hand the ServerAuthConfig (and thereby the callback
 * handler / realm) created for one web application to another.
 */
public class TestSimpleAuthConfigProvider {

    @Test
    public void testServerAuthConfigNotSharedAcrossContexts() throws Exception {
        SimpleAuthConfigProvider provider = new SimpleAuthConfigProvider(null, null);

        CallbackHandler handlerA = callbacks -> { /* NO-OP */ };
        CallbackHandler handlerB = callbacks -> { /* NO-OP */ };

        ServerAuthConfig configA = provider.getServerAuthConfig("HttpServlet", "localhost /a", handlerA);
        ServerAuthConfig configB = provider.getServerAuthConfig("HttpServlet", "localhost /b", handlerB);

        Assert.assertNotNull(configA);
        Assert.assertNotNull(configB);
        Assert.assertNotSame(configA, configB);
        Assert.assertEquals("localhost /a", configA.getAppContext());
        Assert.assertEquals("localhost /b", configB.getAppContext());
    }
}
