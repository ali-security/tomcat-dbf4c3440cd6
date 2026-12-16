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
package org.apache.tomcat.util.net;

import org.junit.Assert;
import org.junit.Test;

public class TestAbstractEndpointCheckSni {

    private static NioEndpoint createEndpoint() {
        NioEndpoint endpoint = new NioEndpoint();
        endpoint.setSSLEnabled(true);
        endpoint.setStrictSni(true);

        SSLHostConfig hostA = new SSLHostConfig();
        hostA.setHostName("a.example.com");
        endpoint.addSslHostConfig(hostA);

        SSLHostConfig hostB = new SSLHostConfig();
        hostB.setHostName("b.example.com");
        endpoint.addSslHostConfig(hostB);

        endpoint.setDefaultSSLHostConfigName("a.example.com");
        return endpoint;
    }


    @Test
    public void testSameHost() {
        NioEndpoint endpoint = createEndpoint();
        Assert.assertTrue(endpoint.checkSni("a.example.com", "a.example.com"));
        Assert.assertTrue(endpoint.checkSni("a.example.com", "A.EXAMPLE.COM"));
    }


    @Test
    public void testDifferentHost() {
        NioEndpoint endpoint = createEndpoint();
        Assert.assertFalse(endpoint.checkSni("a.example.com", "b.example.com"));
    }


    @Test
    public void testDifferentHostUpperCase() {
        NioEndpoint endpoint = createEndpoint();
        // Upper case protocol host name must not fall back to the default SSLHostConfig
        Assert.assertFalse(endpoint.checkSni("a.example.com", "B.EXAMPLE.COM"));
        Assert.assertFalse(endpoint.checkSni("a.example.com", "B.example.com"));
    }


    @Test
    public void testUnknownHostUsesDefault() {
        NioEndpoint endpoint = createEndpoint();
        Assert.assertTrue(endpoint.checkSni("a.example.com", "c.example.com"));
        Assert.assertTrue(endpoint.checkSni("a.example.com", "C.EXAMPLE.COM"));
    }
}
