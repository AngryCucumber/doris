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

#include "olap/rowset/segment_v2/inverted_index/query_v2/collect/doc_set_collector.h"

#include "olap/rowset/segment_v2/inverted_index/query_v2/collect/multi_segment_util.h"

namespace doris::segment_v2::inverted_index::query_v2 {

inline void append_shifted_null_bitmap(const ScorerPtr& scorer, const NullBitmapResolver* resolver,
                                       uint32_t doc_base,
                                       const std::shared_ptr<roaring::Roaring>& null_bitmap) {
    if (null_bitmap == nullptr || resolver == nullptr || !scorer->has_null_bitmap(resolver)) {
        return;
    }
    const auto* local_null = scorer->get_null_bitmap(resolver);
    if (local_null == nullptr || local_null->isEmpty()) {
        return;
    }
    if (doc_base == 0) {
        *null_bitmap |= *local_null;
    } else {
        for (uint32_t local_doc : *local_null) {
            null_bitmap->add(local_doc + doc_base);
        }
    }
}

void collect_single_scorer(const WeightPtr& weight, const QueryExecutionContext& context,
                           const std::string& binding_key,
                           const std::shared_ptr<roaring::Roaring>& roaring,
                           const CollectionSimilarityPtr& similarity, bool enable_scoring,
                           const std::shared_ptr<roaring::Roaring>& null_bitmap) {
    auto scorer = weight->scorer(context, binding_key);
    if (!scorer) {
        return;
    }

    uint32_t doc = scorer->doc();
    while (doc != TERMINATED) {
        roaring->add(doc);
        if (enable_scoring && similarity) {
            similarity->collect(doc, scorer->score());
        }
        doc = scorer->advance();
    }
    append_shifted_null_bitmap(scorer, context.null_resolver, 0, null_bitmap);
}

void collect_multi_segment_doc_set(const WeightPtr& weight, const QueryExecutionContext& context,
                                   const std::string& binding_key,
                                   const std::shared_ptr<roaring::Roaring>& roaring,
                                   const CollectionSimilarityPtr& similarity, bool enable_scoring,
                                   const std::shared_ptr<roaring::Roaring>& null_bitmap) {
    if (context.readers.empty()) {
        collect_single_scorer(weight, context, binding_key, roaring, similarity, enable_scoring,
                              null_bitmap);
        return;
    }

    for_each_index_segment(
            context, binding_key, [&](const QueryExecutionContext& seg_ctx, uint32_t doc_base) {
                auto scorer = weight->scorer(seg_ctx, binding_key);
                if (!scorer) {
                    return;
                }

                uint32_t doc = scorer->doc();
                while (doc != TERMINATED) {
                    uint32_t global_doc = doc + doc_base;
                    roaring->add(global_doc);
                    if (enable_scoring && similarity) {
                        similarity->collect(global_doc, scorer->score());
                    }
                    doc = scorer->advance();
                }
                append_shifted_null_bitmap(scorer, seg_ctx.null_resolver, doc_base, null_bitmap);
            });
}

} // namespace doris::segment_v2::inverted_index::query_v2
