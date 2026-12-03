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

import java.io.IOException;
import java.io.InputStream;
import java.util.Map;
import javax.xml.XMLConstants;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import org.apache.commons.lang3.StringUtils;
import org.xml.sax.Attributes;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.SAXParseException;
import org.xml.sax.helpers.DefaultHandler;

/** Reads SOAP 1.1 RPC requests from the client SDK. */
public final class SOAPRPCRequestReader {

    /** Maximum element depth, with the Envelope at depth one. */
    public static final int MAX_DEPTH = 32;

    private static final String SOAP_NS = "http://schemas.xmlsoap.org/soap/envelope/";
    private static final String OPERATION_NS = "http://isp.com/wsdl";
    private static final String XML_SPACE = " \t\r\n";

    private SOAPRPCRequestReader() {
    }

    public static SOAPRPCRequest read(InputStream request) throws SOAPRPCDecodingException {
        Handler handler = new Handler();
        try {
            newParser().parse(new InputSource(request), handler);
        } catch (Abort e) {
            throw new SOAPRPCDecodingException(e.getMessage());
        } catch (SAXException e) {
            throw new SOAPRPCDecodingException("Request cannot be parsed");
        } catch (IOException e) {
            throw new SOAPRPCDecodingException("Request cannot be read");
        }
        return handler.toRequest();
    }

    private static SAXParser newParser() {
        SAXParserFactory factory = SAXParserFactory.newDefaultInstance();
        factory.setNamespaceAware(true);
        factory.setValidating(false);
        factory.setXIncludeAware(false);
        try {
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            SAXParser parser = factory.newSAXParser();
            parser.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            parser.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
            return parser;
        } catch (ParserConfigurationException | SAXException e) {
            throw new IllegalStateException("Cannot configure the SOAP-RPC request parser", e);
        }
    }

    private static final class Abort extends SAXException {
        private static final long serialVersionUID = 1L;

        private Abort(String message) {
            super(message);
        }
    }

    private static final class Handler extends DefaultHandler {
        private int depth;
        private boolean seenHeader;
        private boolean seenBody;
        private boolean inHeader;
        private String operation;

        @Override
        public void startElement(String uri, String localName, String qName,
                Attributes attributes) throws SAXException {
            if (++depth > MAX_DEPTH) {
                throw new Abort("Element depth exceeds " + MAX_DEPTH);
            }
            if (depth == 1) {
                if (!SOAP_NS.equals(uri) || !"Envelope".equals(localName)) {
                    throw new Abort("Root element is not a SOAP 1.1 Envelope");
                }
            } else if (depth == 2) {
                startEnvelopeChild(uri, localName);
            } else if (!inHeader && depth == 3) {
                if (operation != null || !OPERATION_NS.equals(uri)) {
                    throw new Abort("Expected exactly one operation in " + OPERATION_NS);
                }
                operation = localName;
            } else if (!inHeader) {
                throw new Abort("Operation arguments are not supported");
            }
        }

        private void startEnvelopeChild(String uri, String localName) throws Abort {
            if (SOAP_NS.equals(uri) && "Header".equals(localName) && !seenHeader && !seenBody) {
                seenHeader = true;
                inHeader = true;
            } else if (SOAP_NS.equals(uri) && "Body".equals(localName) && !seenBody) {
                seenBody = true;
            } else {
                throw new Abort("Expected one SOAP Body after an optional SOAP Header");
            }
        }

        @Override
        public void endElement(String uri, String localName, String qName) {
            if (depth == 2) {
                inHeader = false;
            }
            depth--;
        }

        @Override
        public void characters(char[] characters, int start, int length) throws SAXException {
            if (!inHeader && !StringUtils.containsOnly(new String(characters, start, length), XML_SPACE)) {
                throw new Abort("Unexpected character data outside a scalar argument");
            }
        }

        @Override
        public void error(SAXParseException error) throws SAXException {
            throw error;
        }

        private SOAPRPCRequest toRequest() throws SOAPRPCDecodingException {
            if (!seenBody || operation == null) {
                throw new SOAPRPCDecodingException("Expected one SOAP Body with one operation");
            }
            return new SOAPRPCRequest(operation, Map.of());
        }
    }
}
