/*
 * The contents of this file are subject to the terms of the Common Development and
 * Distribution License (the License). You may not use this file except in compliance with the
 * License.
 *
 * You can obtain a copy of the License at legal/CDDLv1.0.txt. See the License for the
 * specific language governing permission and limitations under the License.
 *
 * When distributing Covered Software, include this CDDL Header Notice in each file and include
 * the License file at legal/CDDLv1.0.txt. If applicable, add the following below the CDDL
 * Header, with the fields enclosed by brackets [] replaced by your own identifying
 * information: "Portions copyright [year] [name of copyright owner]".
 *
 * Copyright 2026 3A Systems, LLC.
 */
package com.sun.identity.shared.jaxrpc;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.lang.reflect.Method;
import java.util.Collection;
import java.util.Map;

/** Writes SOAP 1.1 RPC/encoded responses in the format recorded from the JAX-RPC RI. */
public final class SOAPRPCResponseWriter {

    static final String RESPONSE_NAMESPACE = " xmlns:ans1=\"http://isp.com/wsdl\"";
    static final String BODY_END = "</env:Body></env:Envelope>";

    private static final String INTERNAL_NAMESPACE =
            " xmlns:ns1=\"http://java.sun.com/jax-rpc-ri/internal\"";
    private static final String ENVELOPE_WITHOUT_NS1 =
            SOAPClient.ENVELOPE.replace(INTERNAL_NAMESPACE, "");

    private SOAPRPCResponseWriter() {
    }

    /** Returns the opening envelope for the configured RPC endpoint interface. */
    public static String envelopeFor(Class<?> endpointInterface) {
        for (Method method : endpointInterface.getMethods()) {
            if (isCollectionOrMap(method.getReturnType())) {
                return SOAPClient.ENVELOPE;
            }
            for (Class<?> parameter : method.getParameterTypes()) {
                if (isCollectionOrMap(parameter)) {
                    return SOAPClient.ENVELOPE;
                }
            }
        }
        return ENVELOPE_WITHOUT_NS1;
    }

    private static boolean isCollectionOrMap(Class<?> type) {
        return Collection.class.isAssignableFrom(type) || Map.class.isAssignableFrom(type);
    }

    /** Writes a void response for the supplied operation name from the endpoint interface. */
    public static byte[] voidResult(String envelope, String operation) {
        return responseStart(envelope, operation)
                .append("/>").append(BODY_END).toString().getBytes(UTF_8);
    }

    private static StringBuilder responseStart(String envelope, String operation) {
        return new StringBuilder(envelope)
                .append("<env:Body><ans1:").append(operation).append("Response")
                .append(RESPONSE_NAMESPACE);
    }
}
