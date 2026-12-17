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

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.channels.AsynchronousServerSocketChannel;
import java.nio.channels.AsynchronousSocketChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.AbstractEndpoint.Handler;
import org.apache.tomcat.util.net.Nio2Endpoint.Nio2SocketWrapper;
import org.apache.tomcat.util.net.NioEndpoint.NioSocketWrapper;

/**
 * The NIO and NIO2 connectors re-use channel objects. Once a connection has
 * been closed by the endpoint, the socket wrapper for that connection must
 * continue to report that it is closed even after the channel has been
 * re-used for a new connection. Otherwise, a component still holding the old
 * socket wrapper (e.g. a delayed async timeout) could read from or write to
 * the new connection.
 */
public class TestSocketWrapperIsClosed {

    private static final int BUFFER_SIZE = 8192;
    private static final long WAIT_SECONDS = 10;


    @Test
    public void testNioWrapperClosedAfterChannelReuse() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        endpoint.setHandler(new TesterHandler<NioChannel>());
        NioEndpoint.Poller poller = endpoint.new Poller();

        try (ServerSocketChannel server = ServerSocketChannel.open()) {
            server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));

            try (SocketChannel client1 = SocketChannel.open(server.getLocalAddress());
                    SocketChannel accepted1 = server.accept();
                    SocketChannel client2 = SocketChannel.open(server.getLocalAddress());
                    SocketChannel accepted2 = server.accept()) {

                NioChannel channel = new NioChannel(accepted1,
                        new SocketBufferHandler(BUFFER_SIZE, BUFFER_SIZE, false));
                NioSocketWrapper wrapper = new NioSocketWrapper(channel, endpoint);
                accepted1.configureBlocking(false);
                SelectionKey key = accepted1.register(poller.getSelector(), SelectionKey.OP_READ,
                        wrapper);
                Assert.assertFalse(wrapper.isClosed());

                // The poller closes the first connection
                Assert.assertSame(wrapper, poller.cancelledKey(key));
                Assert.assertTrue(wrapper.isClosed());

                // The endpoint re-uses the channel for a second connection
                channel.setIOChannel(accepted2);
                channel.reset();
                Assert.assertTrue(channel.isOpen());

                // The wrapper for the first connection must remain closed
                Assert.assertTrue("Closed wrapper reports open after channel re-use",
                        wrapper.isClosed());
            }
        } finally {
            poller.getSelector().close();
        }
    }


    @Test
    public void testNio2WrapperClosedAfterChannelReuse() throws Exception {
        Nio2Endpoint endpoint = new Nio2Endpoint();
        endpoint.setHandler(new TesterHandler<Nio2Channel>());

        try (AsynchronousServerSocketChannel server = AsynchronousServerSocketChannel.open()) {
            server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));

            try (AsynchronousSocketChannel client1 = AsynchronousSocketChannel.open();
                    AsynchronousSocketChannel accepted1 = connect(server, client1);
                    AsynchronousSocketChannel client2 = AsynchronousSocketChannel.open();
                    AsynchronousSocketChannel accepted2 = connect(server, client2)) {

                Nio2Channel channel = new Nio2Channel(
                        new SocketBufferHandler(BUFFER_SIZE, BUFFER_SIZE, false));
                Nio2SocketWrapper wrapper = new Nio2SocketWrapper(channel, endpoint);
                channel.reset(accepted1, wrapper);
                Assert.assertFalse(wrapper.isClosed());

                // The endpoint closes the first connection
                endpoint.closeSocket(wrapper);
                Assert.assertTrue(wrapper.isClosed());

                // The endpoint re-uses the channel for a second connection
                Nio2SocketWrapper wrapper2 = new Nio2SocketWrapper(channel, endpoint);
                channel.reset(accepted2, wrapper2);
                Assert.assertTrue(channel.isOpen());
                Assert.assertFalse(wrapper2.isClosed());

                // The wrapper for the first connection must remain closed
                Assert.assertTrue("Closed wrapper reports open after channel re-use",
                        wrapper.isClosed());
            }
        }
    }


    private static AsynchronousSocketChannel connect(AsynchronousServerSocketChannel server,
            AsynchronousSocketChannel client) throws Exception {
        Future<AsynchronousSocketChannel> accepted = server.accept();
        client.connect(server.getLocalAddress()).get(WAIT_SECONDS, TimeUnit.SECONDS);
        return accepted.get(WAIT_SECONDS, TimeUnit.SECONDS);
    }


    private static class TesterHandler<S> implements Handler<S> {

        @Override
        public SocketState process(SocketWrapperBase<S> socket, SocketEvent status) {
            return SocketState.CLOSED;
        }

        @Override
        public Object getGlobal() {
            return null;
        }

        @Override
        public Set<S> getOpenSockets() {
            return Collections.emptySet();
        }

        @Override
        public void release(SocketWrapperBase<S> socketWrapper) {
            // NO-OP
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        public void recycle() {
            // NO-OP
        }
    }
}
