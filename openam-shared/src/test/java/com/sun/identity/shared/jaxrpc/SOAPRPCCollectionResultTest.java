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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.Date;
import java.util.GregorianCalendar;
import java.util.Hashtable;
import java.util.LinkedHashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Stack;
import java.util.TimeZone;

import org.testng.annotations.Test;

public class SOAPRPCCollectionResultTest {

    @Test
    public void nestedScalarsAndNilUseRiTypes() throws SOAPRPCEncodingException {
        assertThat(nested("item", "<&>\r\n\t"))
                .isEqualTo("<item xsi:type=\"xsd:string\">&lt;&amp;&gt;\r\n\t</item>");
        assertThat(nested("item", 7)).isEqualTo("<item xsi:type=\"xsd:int\">7</item>");
        assertThat(nested("item", true)).isEqualTo("<item xsi:type=\"enc:boolean\">true</item>");
        assertThat(nested("item", 7L)).isEqualTo("<item xsi:type=\"enc:long\">7</item>");
        assertThat(nested("item", null)).isEqualTo("<item xsi:type=\"xsd:anyType\" xsi:nil=\"1\"/>");
    }

    @Test
    public void typedMapKeysAndNilValuesUseNestedEncoder() throws SOAPRPCEncodingException {
        Map<Object, Object> map = new LinkedHashMap<>();
        map.put(5, "v");
        map.put(null, null);
        assertThat(nested("item", map)).isEqualTo(
                "<item xsi:type=\"ns1:hashMap\" enc:arrayType=\"ns1:mapEntry[2]\">"
                + "<item xsi:type=\"ns1:mapEntry\"><key xsi:type=\"xsd:int\">5</key>"
                + "<value xsi:type=\"xsd:string\">v</value></item>"
                + "<item xsi:type=\"ns1:mapEntry\"><key xsi:type=\"xsd:anyType\" xsi:nil=\"1\"/>"
                + "<value xsi:type=\"xsd:anyType\" xsi:nil=\"1\"/></item></item>");
    }

    @Test
    public void collectionFallbacksFollowTheSupportedTypes() throws SOAPRPCEncodingException {
        assertThat(nested("item", Collections.emptySet()))
                .isEqualTo("<item xsi:type=\"ns1:hashSet\" enc:arrayType=\"xsd:anyType[0]\"/>");
        assertThat(nested("item", List.of("a")))
                .isEqualTo("<item xsi:type=\"ns1:arrayList\" enc:arrayType=\"xsd:anyType[1]\">"
                        + "<item xsi:type=\"xsd:string\">a</item></item>");
        assertThat(nested("item", Map.of()))
                .isEqualTo("<item xsi:type=\"ns1:hashMap\" enc:arrayType=\"ns1:mapEntry[0]\"/>");
        assertThat(nested("item", new Stack<>()))
                .isEqualTo("<item xsi:type=\"ns1:vector\" enc:arrayType=\"xsd:anyType[0]\"/>");
        for (Map<?, ?> map : List.of(new Hashtable<>(), new Properties())) {
            assertThat(nested("item", map))
                    .isEqualTo("<item xsi:type=\"ns1:hashMap\" enc:arrayType=\"ns1:mapEntry[0]\"/>");
        }
    }

    @Test
    public void dateUsesGregorianUtcMillisecondsAndRiBcRollover() throws SOAPRPCEncodingException {
        TimeZone oldZone = TimeZone.getDefault();
        Locale oldLocale = Locale.getDefault(Locale.Category.FORMAT);
        TimeZone gmt = TimeZone.getTimeZone("GMT");
        try {
            TimeZone.setDefault(TimeZone.getTimeZone("Europe/Moscow"));
            Locale.setDefault(Locale.Category.FORMAT, Locale.forLanguageTag("th-TH"));
            assertThat(nested("value", new java.sql.Date(0L)))
                    .isEqualTo("<value xsi:type=\"enc:dateTime\">1970-01-01T00:00:00.000Z</value>");
            assertThat(nested("value", new Date(1234567890123L)))
                    .isEqualTo("<value xsi:type=\"enc:dateTime\">2009-02-13T23:31:30.123Z</value>");

            GregorianCalendar bc = new GregorianCalendar(gmt, Locale.US);
            bc.clear();
            bc.set(Calendar.ERA, GregorianCalendar.BC);
            bc.set(5, Calendar.FEBRUARY, 29);
            Date leapDay = bc.getTime();
            assertThat(bc.get(Calendar.DAY_OF_MONTH)).isEqualTo(29);
            assertThat(nested("value", leapDay))
                    .isEqualTo("<value xsi:type=\"enc:dateTime\">-0005-03-01T00:00:00.000Z</value>");
        } finally {
            Locale.setDefault(Locale.Category.FORMAT, oldLocale);
            TimeZone.setDefault(oldZone);
        }
    }

    @Test
    public void unsupportedNestedValuesReportOnlyTheirType() {
        Object unsupported = new Object() {
            @Override
            public String toString() {
                throw new AssertionError("Unsupported values must not be rendered");
            }
        };
        for (Object value : new Object[] {
            new byte[][] {{1, 2}}, new ArrayDeque<>(), new GregorianCalendar(), unsupported
        }) {
            assertThatThrownBy(() -> nested("value", value))
                    .isExactlyInstanceOf(SOAPRPCEncodingException.class)
                    .hasMessage("Unsupported SOAP-RPC value class " + value.getClass().getName());
        }
    }

    @Test
    public void cycleFailsAndSharedSubtreeRemainsInline() throws SOAPRPCEncodingException {
        Map<String, Object> cyclic = new LinkedHashMap<>();
        List<Object> children = new ArrayList<>();
        cyclic.put("child", children);
        children.add(cyclic);
        assertThatThrownBy(() -> nested("item", cyclic))
                .isExactlyInstanceOf(SOAPRPCEncodingException.class)
                .hasMessage("Cyclic SOAP-RPC collection value");

        List<String> shared = new LinkedList<>(List.of("x"));
        String subtree = "<item xsi:type=\"ns1:linkedList\" enc:arrayType=\"xsd:anyType[1]\">"
                + "<item xsi:type=\"xsd:string\">x</item></item>";
        assertThat(nested("item", List.of(shared, shared)))
                .isEqualTo("<item xsi:type=\"ns1:arrayList\" enc:arrayType=\"xsd:anyType[2]\">"
                        + subtree + subtree + "</item>");
    }

    private static String nested(String name, Object value) throws SOAPRPCEncodingException {
        StringBuilder xml = new StringBuilder();
        SOAPRPCResponseWriter.appendNestedValue(xml, name, value);
        return xml.toString();
    }
}
