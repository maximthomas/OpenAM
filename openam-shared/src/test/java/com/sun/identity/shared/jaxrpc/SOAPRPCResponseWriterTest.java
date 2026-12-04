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

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.util.LinkedList;
import java.util.Map;
import java.util.Set;

import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

public class SOAPRPCResponseWriterTest {

    private interface ScalarEndpoint {
        void checkForLocal();
    }

    private interface CollectionParameterEndpoint extends ScalarEndpoint {
        void put(Set<String> values);
    }

    private interface MapParameterEndpoint extends ScalarEndpoint {
        void put(Map<String, String> values);
    }

    private interface MapResultEndpoint extends ScalarEndpoint {
        Map<String, String> read();
    }

    private interface CollectionResultEndpoint extends ScalarEndpoint {
        LinkedList<String> list();
    }

    private interface InheritedCollectionResultEndpoint extends CollectionResultEndpoint {
    }

    @DataProvider
    public Object[][] voidResponses() {
        return new Object[][] {
            {ScalarEndpoint.class, "FSAssertionManagerIF/checkForLocal__ok"},
            {CollectionParameterEndpoint.class, "SMSObjectIF/checkForLocal__ok"},
            {MapParameterEndpoint.class, "SMSObjectIF/checkForLocal__ok"},
            {MapResultEndpoint.class, "SMSObjectIF/checkForLocal__ok"},
            {InheritedCollectionResultEndpoint.class, "SMSObjectIF/checkForLocal__ok"}
        };
    }

    @Test(dataProvider = "voidResponses")
    public void voidResponseMatchesRi(Class<?> endpoint, String fixture) throws IOException {
        byte[] actual = SOAPRPCResponseWriter.voidResult(
                SOAPRPCResponseWriter.envelopeFor(endpoint), "checkForLocal");
        assertMatchesRi(fixture, actual);
    }

    private static void assertMatchesRi(String fixture, byte[] actual) throws IOException {
        String path = "/com/sun/identity/jaxrpc/golden/scalar-results/" + fixture + ".response.xml";
        try (InputStream expected = SOAPRPCResponseWriterTest.class.getResourceAsStream(path)) {
            assertThat(expected).as(path).isNotNull();
            assertThat(actual).as(path).containsExactly(expected.readAllBytes());
        }
    }
}
