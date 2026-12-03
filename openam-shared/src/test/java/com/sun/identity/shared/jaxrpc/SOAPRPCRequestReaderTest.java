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
import static org.testng.Assert.expectThrows;

import com.sun.identity.shared.xml.XMLUtils;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import javax.xml.XMLConstants;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.xml.sax.XMLReader;

@Test
public class SOAPRPCRequestReaderTest {

    private static final String SOAP_NS = "http://schemas.xmlsoap.org/soap/envelope/";
    private static final String OPERATION = "<m:read/>";

    public void decodesArgumentlessClientRequest() throws Exception {
        String xml = new SOAPClient().encodeMessage("checkForLocal", new Object[0]);
        SOAPRPCRequest request = decode(xml);
        assertThat(request.getOperation()).isEqualTo("checkForLocal");
        assertThat(request.getPositions()).isEmpty();
    }

    public void acceptsHeaderAtDepth32AndIgnoresItsElements() throws Exception {
        assertThat(decode(envelope(headerAtDepth(32) + body(OPERATION))).getOperation())
            .isEqualTo("read");
    }

    public void rejectsHeaderAtDepth33() {
        assertThat(rejected(envelope(headerAtDepth(33) + body(OPERATION))))
            .hasMessageContaining("Element depth exceeds 32");
    }

    @DataProvider
    private static Object[][] invalidEnvelopes() {
        return new Object[][] {
            {"SOAP 1.2", envelope(body(OPERATION)).replace(SOAP_NS,
                "http://www.w3.org/2003/05/soap-envelope")},
            {"missing Body", envelope("<s:Header/>")},
            {"duplicate Body", envelope(body(OPERATION) + body(""))},
            {"empty Body", envelope(body(""))},
            {"extra operation", envelope(body(OPERATION + "<m:second/>"))},
            {"foreign operation", envelope(body("<read xmlns=\"urn:foreign\"/>"))}
        };
    }

    @Test(dataProvider = "invalidEnvelopes")
    public void rejectsInvalidEnvelope(String invalidShape, String xml) {
        assertThat(rejected(xml).getMessage()).as(invalidShape).isNotEmpty();
    }

    public void rejectsRepeatedOrMisplacedHeader() {
        rejected(envelope("<s:Header/><s:Header/>" + body(OPERATION)));
        rejected(envelope(body(OPERATION) + "<s:Header/>"));
    }

    public void rejectsForeignEnvelopeChildrenAndStrayText() {
        rejected(envelope("<m:Header/>" + body(OPERATION)));
        rejected(envelope("stray" + body(OPERATION)));
        rejected(envelope(body("stray" + OPERATION)));
        rejected(envelope(body("<m:read>stray</m:read>")));
    }

    public void rejectsBareDoctypeOnOtherwiseValidEnvelope() throws Exception {
        String xml = envelope(body(OPERATION));
        assertThat(decode(xml).getOperation()).isEqualTo("read");
        assertThat(rejected("<!DOCTYPE s:Envelope>" + xml)).hasMessage("Request cannot be parsed");
    }

    public void rejectsMalformedXmlWithSafeDiagnostics() {
        String xml = envelope(body(OPERATION)).replace("</s:Envelope>", "<m:privateMarker");
        SOAPRPCDecodingException error = rejected(xml);
        assertThat(error).hasMessage("Request cannot be parsed");
        assertThat(error.getCause()).isNull();
    }

    public void leavesSharedParserConfigurationUntouched() throws Exception {
        String feature = "http://apache.org/xml/features/disallow-doctype-decl";
        XMLReader shared = XMLUtils.getSafeSAXParser(false).getXMLReader();
        boolean original = shared.getFeature(feature);
        try {
            shared.setFeature(feature, false);
            decode(envelope(body(OPERATION)));
            assertThat(shared.getFeature(feature)).isFalse();
        } finally {
            shared.setFeature(feature, original);
        }
    }

    private static String headerAtDepth(int depth) {
        return "<s:Header>" + "<m:ignored>".repeat(depth - 2)
            + "</m:ignored>".repeat(depth - 2) + "</s:Header>";
    }

    private static String envelope(String contents) {
        return "<s:Envelope xmlns:s=\"" + SOAP_NS + "\" xmlns:m=\"http://isp.com/wsdl\""
            + " xmlns:i=\"" + XMLConstants.W3C_XML_SCHEMA_INSTANCE_NS_URI + "\""
            + " xmlns:xsd=\"" + XMLConstants.W3C_XML_SCHEMA_NS_URI + "\">"
            + contents + "</s:Envelope>";
    }

    private static String body(String contents) {
        return "<s:Body>" + contents + "</s:Body>";
    }

    private static SOAPRPCRequest decode(String xml) throws SOAPRPCDecodingException {
        return SOAPRPCRequestReader.read(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }

    private static SOAPRPCDecodingException rejected(String xml) {
        return expectThrows(SOAPRPCDecodingException.class, () -> decode(xml));
    }
}
