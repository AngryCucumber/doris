// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.
// Modified for MassDB SQL. See MODIFICATIONS.md for details.

package org.apache.doris.httpv2.restv2;

import org.apache.doris.catalog.Env;
import org.apache.doris.common.Config;
import org.apache.doris.common.util.JsonUtil;
import org.apache.doris.datasource.CatalogIf;
import org.apache.doris.datasource.es.EsExternalCatalog;
import org.apache.doris.httpv2.entity.ResponseEntityBuilder;
import org.apache.doris.httpv2.rest.RestBaseController;
import org.apache.doris.massdb.license.LicenseQueryGuard;
import org.apache.doris.massdb.license.LicenseSqlException;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.common.collect.Maps;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.json.simple.JSONValue;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

import java.io.BufferedReader;
import java.io.IOException;
import java.util.Map;

@RestController
@RequestMapping("/rest/v2/api/es_catalog")
public class ESCatalogAction extends RestBaseController {

    private static final Logger LOG = LogManager.getLogger(ESCatalogAction.class);
    private static final String CATALOG = "catalog";
    private static final String TABLE = "table";
    private static final int MAX_SEARCH_BODY_CHARS = 16 * 1024 * 1024;

    @FunctionalInterface
    private interface EsAction {
        String run(EsExternalCatalog esExternalCatalog, String tableName, String body);
    }

    private static final class BodyTooLargeException extends IOException {
        private static final long serialVersionUID = 1L;

        private BodyTooLargeException() {
            super("request body exceeds maximum allowed size");
        }
    }

    private Object handleRequest(HttpServletRequest request, HttpServletResponse response,
            boolean protectedRead, EsAction action) {
        if (Config.enable_all_http_auth) {
            executeCheckPassword(request, response);
        }

        if (needRedirect(request.getScheme())) {
            return redirectToHttps(request);
        }

        String tableName = request.getParameter(TABLE);
        if (!protectedRead && !isMappingIndexSelector(tableName)) {
            return ResponseEntityBuilder.badRequest("invalid ES index selector");
        }

        if (protectedRead) {
            try {
                // Catalog initialization can already contact ES; admit the request before it starts.
                LicenseQueryGuard.checkProtectedRead();
            } catch (LicenseSqlException e) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN).body(JSONValue.parse(e.getMessage()));
            }
        }

        Map<String, Object> resultMap = Maps.newHashMap();
        Env env = Env.getCurrentEnv();
        String catalogName = request.getParameter(CATALOG);
        CatalogIf catalog = env.getCatalogMgr().getCatalog(catalogName);
        if (!(catalog instanceof EsExternalCatalog)) {
            return ResponseEntityBuilder.badRequest("unknown ES Catalog: " + catalogName);
        }
        String body = null;
        if (protectedRead) {
            try {
                body = getRequestBody(request);
            } catch (BodyTooLargeException e) {
                return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE).body(e.getMessage());
            } catch (IOException e) {
                return ResponseEntityBuilder.okWithCommonError(e.getMessage());
            }
        }
        EsExternalCatalog esExternalCatalog = (EsExternalCatalog) catalog;
        esExternalCatalog.makeSureInitialized();
        String result = action.run(esExternalCatalog, tableName, body);
        ObjectNode jsonResult = JsonUtil.parseObject(result);

        resultMap.put("catalog", catalogName);
        resultMap.put("table", tableName);
        resultMap.put("result", jsonResult);

        return ResponseEntityBuilder.ok(resultMap);
    }

    private static boolean isMappingIndexSelector(String selector) {
        if (selector == null || selector.isEmpty()) {
            return false;
        }
        // The client appends /_mapping to this value. Keep it within one URL path segment,
        // so metadata requests cannot become searches through a query, fragment or encoded separator.
        for (int i = 0; i < selector.length(); i++) {
            char ch = selector.charAt(i);
            if (ch == '/' || ch == '\\' || ch == '?' || ch == '#' || ch == '%'
                    || Character.isWhitespace(ch) || Character.isSpaceChar(ch) || Character.isISOControl(ch)) {
                return false;
            }
        }
        return true;
    }

    @RequestMapping(path = "/get_mapping", method = RequestMethod.GET)
    public Object getMapping(HttpServletRequest request, HttpServletResponse response) {
        return handleRequest(request, response, false, (esExternalCatalog, tableName, body) ->
            esExternalCatalog.getEsRestClient().getMapping(tableName));
    }

    @RequestMapping(path = "/search", method = RequestMethod.POST)
    public Object search(HttpServletRequest request, HttpServletResponse response) {
        return handleRequest(request, response, true, (esExternalCatalog, tableName, body) ->
            esExternalCatalog.getEsRestClient().searchIndex(tableName, body));
    }

    private String getRequestBody(HttpServletRequest request) throws IOException {
        BufferedReader reader = request.getReader();
        StringBuilder builder = new StringBuilder();
        char[] buffer = new char[8192];
        int read;
        while ((read = reader.read(buffer)) != -1) {
            if (builder.length() + read > MAX_SEARCH_BODY_CHARS) {
                throw new BodyTooLargeException();
            }
            builder.append(buffer, 0, read);
        }
        return builder.toString();
    }
}
