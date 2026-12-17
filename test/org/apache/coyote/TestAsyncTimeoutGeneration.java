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
package org.apache.coyote;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.http11.Http11NioProtocol;
import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.net.AbstractEndpoint.Handler.SocketState;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketEvent;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * An async timeout is calculated on one thread and dispatched to another. If
 * the async request completes and the processor is re-used for a new async
 * request before the timeout is processed, the stale timeout must not be
 * applied to the new request (otherwise the response may be sent to the wrong
 * client).
 */
public class TestAsyncTimeoutGeneration {

    @Test
    public void testStaleTimeoutIsIgnored() {
        TesterSocketWrapper wrapper = new TesterSocketWrapper(new TesterNioChannel());
        TesterProcessor processor = new TesterProcessor();
        processor.setSocketWrapper(wrapper);

        // First async request
        processor.action(ActionCode.ASYNC_START, new TesterAsyncContextCallback());
        Assert.assertTrue(processor.isAsync());

        // Container triggers the async timeout for the first request
        processor.timeoutAsync(-1);
        Assert.assertEquals(1, wrapper.getTimeoutCount());
        Assert.assertTrue(processor.checkAsyncTimeoutGeneration());

        // Before the timeout is processed, the first request completes and the
        // processor is re-used for a second async request
        processor.recycle();
        processor.action(ActionCode.ASYNC_START, new TesterAsyncContextCallback());
        Assert.assertTrue(processor.isAsync());

        // The timeout belongs to the first request and must be ignored
        Assert.assertFalse(processor.checkAsyncTimeoutGeneration());

        // A timeout for the second request is valid
        processor.timeoutAsync(-1);
        Assert.assertEquals(2, wrapper.getTimeoutCount());
        Assert.assertTrue(processor.checkAsyncTimeoutGeneration());
    }


    /*
     * The TIMEOUT event for the first connection is only processed after that
     * connection has closed and both its channel and its processor have been
     * re-used for a second connection. The stale timeout must not be applied
     * to the second connection.
     */
    @Test
    public void testStaleTimeoutNotAppliedToRecycledConnection() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        // The endpoint re-uses channels
        NioChannel channel = new TesterNioChannel();

        // First connection starts an async request
        TesterSocketWrapper wrapper1 = new TesterSocketWrapper(channel);
        Assert.assertEquals(SocketState.LONG, handler.process(wrapper1, SocketEvent.OPEN_READ));
        Assert.assertEquals(1, protocol.getProcessors().size());
        TesterProcessor processor = protocol.getProcessors().get(0);
        Assert.assertTrue(processor.isAsync());

        // The async timeout thread triggers a timeout for the first request.
        // The TIMEOUT event is dispatched but has not yet been processed.
        processor.timeoutAsync(-1);
        Assert.assertEquals(1, wrapper1.getTimeoutCount());

        // The first connection is closed and its channel and processor are
        // re-used for a second connection that also starts an async request
        handler.release(wrapper1);
        TesterSocketWrapper wrapper2 = new TesterSocketWrapper(channel);
        Assert.assertEquals(SocketState.LONG, handler.process(wrapper2, SocketEvent.OPEN_READ));
        Assert.assertEquals(1, protocol.getProcessors().size());
        Assert.assertTrue(processor.isAsync());
        Assert.assertSame(wrapper2, processor.getSocketWrapper());

        // The stale TIMEOUT for the first connection is now processed
        SocketState state = handler.process(wrapper1, SocketEvent.TIMEOUT);

        // It must not time out (and close) the second connection
        Assert.assertEquals(SocketState.OPEN, state);
        Assert.assertEquals(0, processor.getAdapter().getTimeoutDispatchCount());
        Assert.assertTrue(processor.isAsync());
        Assert.assertTrue(handler.getOpenSockets().contains(channel));
    }


    @Test
    public void testCurrentTimeoutIsProcessed() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        NioChannel channel = new TesterNioChannel();
        TesterSocketWrapper wrapper = new TesterSocketWrapper(channel);

        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));
        TesterProcessor processor = protocol.getProcessors().get(0);

        processor.timeoutAsync(-1);
        Assert.assertEquals(1, wrapper.getTimeoutCount());

        // The timeout belongs to the current async request so it is processed
        SocketState state = handler.process(wrapper, SocketEvent.TIMEOUT);
        Assert.assertEquals(1, processor.getAdapter().getTimeoutDispatchCount());
        Assert.assertEquals(SocketState.CLOSED, state);
        Assert.assertFalse(handler.getOpenSockets().contains(channel));
    }


    @Test
    public void testTimeoutWithoutProcessorIsIgnored() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        NioChannel channel = new TesterNioChannel();
        TesterSocketWrapper wrapper = new TesterSocketWrapper(channel);

        // A timeout for a connection that no longer has a processor must not
        // trigger processing of the connection
        SocketState state = handler.process(wrapper, SocketEvent.TIMEOUT);
        Assert.assertEquals(SocketState.OPEN, state);
        Assert.assertEquals(0, protocol.getProcessors().size());
        Assert.assertFalse(handler.getOpenSockets().contains(channel));
    }


    private static class TesterAsyncContextCallback implements AsyncContextCallback {

        @Override
        public void fireOnComplete() {
            // NO-OP
        }
    }


    private static class TesterProtocol extends Http11NioProtocol {

        private final List<TesterProcessor> processors = new ArrayList<>();

        @Override
        protected Processor createProcessor() {
            TesterProcessor processor = new TesterProcessor();
            processors.add(processor);
            return processor;
        }

        List<TesterProcessor> getProcessors() {
            return processors;
        }
    }


    private static class TesterAdapter implements Adapter {

        private int timeoutDispatchCount = 0;

        int getTimeoutDispatchCount() {
            return timeoutDispatchCount;
        }

        @Override
        public void service(Request req, Response res) {
            // NO-OP
        }

        @Override
        public boolean prepare(Request req, Response res) {
            return true;
        }

        @Override
        public boolean asyncDispatch(Request req, Response res, SocketEvent status) {
            if (status == SocketEvent.TIMEOUT) {
                timeoutDispatchCount++;
                // The timeout ends the request and closes the connection
                return false;
            }
            return true;
        }

        @Override
        public void log(Request req, Response res, long time) {
            // NO-OP
        }

        @Override
        public void checkRecycled(Request req, Response res) {
            // NO-OP
        }

        @Override
        public String getDomain() {
            return null;
        }
    }


    private static class TesterNioChannel extends NioChannel {

        TesterNioChannel() {
            super(null, null);
        }

        @Override
        public String toString() {
            return "TesterNioChannel";
        }
    }


    /*
     * Records TIMEOUT events rather than dispatching them so the test controls
     * when (and with which socket wrapper) the timeout is processed.
     */
    private static class TesterSocketWrapper extends SocketWrapperBase<NioChannel> {

        private int timeoutCount = 0;

        TesterSocketWrapper(NioChannel channel) {
            super(channel, null);
        }

        int getTimeoutCount() {
            return timeoutCount;
        }

        @Override
        public void processSocket(SocketEvent socketStatus, boolean dispatch) {
            if (socketStatus == SocketEvent.TIMEOUT) {
                timeoutCount++;
            }
        }

        @Override
        protected void populateRemoteHost() {
            // NO-OP
        }

        @Override
        protected void populateRemoteAddr() {
            // NO-OP
        }

        @Override
        protected void populateRemotePort() {
            // NO-OP
        }

        @Override
        protected void populateLocalName() {
            // NO-OP
        }

        @Override
        protected void populateLocalAddr() {
            // NO-OP
        }

        @Override
        protected void populateLocalPort() {
            // NO-OP
        }

        @Override
        public int read(boolean block, byte[] b, int off, int len) throws IOException {
            return 0;
        }

        @Override
        public boolean isReadyForRead() throws IOException {
            return false;
        }

        @Override
        public void close() throws IOException {
            // NO-OP
        }

        @Override
        public boolean isClosed() {
            return false;
        }

        @Override
        protected void doWrite(boolean block) throws IOException {
            // NO-OP
        }

        @Override
        public void registerReadInterest() {
            // NO-OP
        }

        @Override
        public void registerWriteInterest() {
            // NO-OP
        }

        @Override
        public SendfileDataBase createSendfileData(String filename, long pos, long length) {
            return null;
        }

        @Override
        public SendfileState processSendfile(SendfileDataBase sendfileData) {
            return SendfileState.DONE;
        }

        @Override
        public void doClientAuth(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public SSLSupport getSslSupport(String clientCertProvider) {
            return null;
        }
    }


    private static class TesterProcessor extends AbstractProcessor {

        private static final Log log = LogFactory.getLog(TesterProcessor.class);

        TesterProcessor() {
            super(null);
            setAdapter(new TesterAdapter());
        }

        @Override
        public TesterAdapter getAdapter() {
            return (TesterAdapter) super.getAdapter();
        }

        @Override
        protected void prepareResponse() throws IOException {
            // NO-OP
        }

        @Override
        protected void finishResponse() throws IOException {
            // NO-OP
        }

        @Override
        protected void ack() {
            // NO-OP
        }

        @Override
        protected void flush() throws IOException {
            // NO-OP
        }

        @Override
        protected int available(boolean doRead) {
            return 0;
        }

        @Override
        protected void setRequestBody(ByteChunk body) {
            // NO-OP
        }

        @Override
        protected void setSwallowResponse() {
            // NO-OP
        }

        @Override
        protected void disableSwallowRequest() {
            // NO-OP
        }

        @Override
        protected boolean isRequestBodyFullyRead() {
            return true;
        }

        @Override
        protected void registerReadInterest() {
            // NO-OP
        }

        @Override
        protected boolean isReady() {
            return true;
        }

        @Override
        protected void executeDispatches(SocketWrapperBase<?> wrapper) {
            // NO-OP
        }

        @Override
        protected boolean flushBufferedWrite() throws IOException {
            return false;
        }

        @Override
        protected SocketState dispatchEndRequest() {
            return SocketState.CLOSED;
        }

        @Override
        protected SocketState service(SocketWrapperBase<?> socketWrapper) throws IOException {
            setSocketWrapper(socketWrapper);
            // Every request starts async processing
            action(ActionCode.ASYNC_START, new TesterAsyncContextCallback());
            return SocketState.LONG;
        }

        @Override
        protected Log getLog() {
            return log;
        }

        @Override
        public void pause() {
            // NO-OP
        }
    }
}
