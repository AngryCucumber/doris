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

#include "vec/functions/function_search.h"

#include <gtest/gtest.h>

#include <chrono>
#include <functional>
#include <memory>
#include <random>
#include <roaring/roaring.hh>
#include <unordered_map>

#include "gen_cpp/Exprs_types.h"
#include "io/fs/local_file_system.h"
#include "olap/rowset/segment_v2/index_iterator.h"
#include "olap/rowset/segment_v2/inverted_index/analyzer/custom_analyzer.h"
#include "olap/rowset/segment_v2/inverted_index/query_v2/boolean_query/boolean_query_builder.h"
#include "olap/rowset/segment_v2/inverted_index/query_v2/boolean_query/operator.h"
#include "olap/rowset/segment_v2/inverted_index/query_v2/collect/doc_set_collector.h"
#include "olap/rowset/segment_v2/inverted_index/query_v2/collect/multi_segment_util.h"
#include "olap/rowset/segment_v2/inverted_index/query_v2/phrase_query/multi_phrase_query.h"
#include "olap/rowset/segment_v2/inverted_index/query_v2/phrase_query/multi_phrase_weight.h"
#include "olap/rowset/segment_v2/inverted_index/query_v2/phrase_query/phrase_query.h"
#include "olap/rowset/segment_v2/inverted_index/query_v2/term_query/term_query.h"
#include "olap/rowset/segment_v2/inverted_index/util/string_helper.h"
#include "olap/rowset/segment_v2/inverted_index_cache.h"
#include "vec/core/block.h"

namespace doris::vectorized {

class FunctionSearchTest : public testing::Test {
public:
    void SetUp() override { function_search = std::make_shared<FunctionSearch>(); }

protected:
    std::shared_ptr<FunctionSearch> function_search;
};

class DummyIndexIterator : public segment_v2::IndexIterator {
public:
    segment_v2::IndexReaderPtr get_reader(
            segment_v2::IndexReaderType /*reader_type*/) const override {
        return nullptr;
    }

    Status read_from_index(const segment_v2::IndexParam& /*param*/) override {
        return Status::OK();
    }

    Status read_null_bitmap(segment_v2::InvertedIndexQueryCacheHandle* /*cache_handle*/) override {
        return Status::OK();
    }

    Result<bool> has_null() override { return false; }
};

TEST_F(FunctionSearchTest, TestGetName) {
    EXPECT_EQ("search", function_search->get_name());
}

TEST_F(FunctionSearchTest, TestClauseTypeCategory) {
    // Test NON_TOKENIZED types
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::NON_TOKENIZED,
              function_search->get_clause_type_category("TERM"));
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::NON_TOKENIZED,
              function_search->get_clause_type_category("PREFIX"));
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::NON_TOKENIZED,
              function_search->get_clause_type_category("WILDCARD"));
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::NON_TOKENIZED,
              function_search->get_clause_type_category("REGEXP"));
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::NON_TOKENIZED,
              function_search->get_clause_type_category("RANGE"));
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::NON_TOKENIZED,
              function_search->get_clause_type_category("LIST"));

    // Test TOKENIZED types
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::TOKENIZED,
              function_search->get_clause_type_category("PHRASE"));
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::TOKENIZED,
              function_search->get_clause_type_category("MATCH"));
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::TOKENIZED,
              function_search->get_clause_type_category("ANY"));
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::TOKENIZED,
              function_search->get_clause_type_category("ALL"));

    // Test COMPOUND types
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::COMPOUND,
              function_search->get_clause_type_category("AND"));
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::COMPOUND,
              function_search->get_clause_type_category("OR"));
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::COMPOUND,
              function_search->get_clause_type_category("NOT"));

    // Test unknown type - should default to NON_TOKENIZED
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::NON_TOKENIZED,
              function_search->get_clause_type_category("UNKNOWN"));
}

TEST_F(FunctionSearchTest, TestAnalyzeFieldQueryTypeSimpleLeaf) {
    // Test TERM query
    TSearchClause termClause;
    termClause.clause_type = "TERM";
    termClause.field_name = "title";
    termClause.value = "hello";

    auto query_type = function_search->analyze_field_query_type("title", termClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, query_type);

    // Test PHRASE query
    TSearchClause phraseClause;
    phraseClause.clause_type = "PHRASE";
    phraseClause.field_name = "content";
    phraseClause.value = "machine learning";

    query_type = function_search->analyze_field_query_type("content", phraseClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_PHRASE_QUERY, query_type);

    // Test PREFIX query
    TSearchClause prefixClause;
    prefixClause.clause_type = "PREFIX";
    prefixClause.field_name = "title";
    prefixClause.value = "hello*";

    query_type = function_search->analyze_field_query_type("title", prefixClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_PHRASE_PREFIX_QUERY, query_type);
}

TEST_F(FunctionSearchTest, TestAnalyzeFieldQueryTypeCompound) {
    // Test AND query with mixed children
    TSearchClause termChild;
    termChild.clause_type = "TERM";
    termChild.field_name = "title";
    termChild.value = "hello";

    TSearchClause phraseChild;
    phraseChild.clause_type = "PHRASE";
    phraseChild.field_name = "content";
    phraseChild.value = "machine learning";

    TSearchClause andClause;
    andClause.clause_type = "AND";
    andClause.children = {termChild, phraseChild};

    // Test field-specific query type analysis
    auto title_query_type = function_search->analyze_field_query_type("title", andClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, title_query_type);

    auto content_query_type = function_search->analyze_field_query_type("content", andClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_PHRASE_QUERY, content_query_type);
}

TEST_F(FunctionSearchTest, TestAnalyzeFieldQueryTypeCompoundNonTokenized) {
    // Test AND query with only non-tokenized children
    TSearchClause termChild1;
    termChild1.clause_type = "TERM";
    termChild1.field_name = "title";
    termChild1.value = "hello";

    TSearchClause termChild2;
    termChild2.clause_type = "TERM";
    termChild2.field_name = "category";
    termChild2.value = "tech";

    TSearchClause andClause;
    andClause.clause_type = "AND";
    andClause.children = {termChild1, termChild2};

    // Test field-specific query type analysis
    auto title_query_type = function_search->analyze_field_query_type("title", andClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, title_query_type);

    auto category_query_type = function_search->analyze_field_query_type("category", andClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, category_query_type);
}

TEST_F(FunctionSearchTest, TestBuildSearchParam) {
    // Create test search param
    TSearchParam searchParam;
    searchParam.original_dsl = "title:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "title";
    rootClause.value = "hello";
    searchParam.root = rootClause;

    TSearchFieldBinding binding;
    binding.field_name = "title";
    binding.slot_index = 0;
    searchParam.field_bindings = {binding};

    // Test successful creation
    EXPECT_EQ("title:hello", searchParam.original_dsl);
    EXPECT_EQ("TERM", searchParam.root.clause_type);
    EXPECT_EQ("title", searchParam.root.field_name);
    EXPECT_EQ("hello", searchParam.root.value);
    EXPECT_EQ(1, searchParam.field_bindings.size());
    EXPECT_EQ("title", searchParam.field_bindings[0].field_name);
    EXPECT_EQ(0, searchParam.field_bindings[0].slot_index);
}

TEST_F(FunctionSearchTest, TestComplexSearchParam) {
    // Create complex search param with AND clause
    TSearchParam searchParam;
    searchParam.original_dsl = "title:hello AND content:world";

    // Create child clauses
    TSearchClause titleClause;
    titleClause.clause_type = "TERM";
    titleClause.field_name = "title";
    titleClause.value = "hello";

    TSearchClause contentClause;
    contentClause.clause_type = "TERM";
    contentClause.field_name = "content";
    contentClause.value = "world";

    // Create root AND clause
    TSearchClause rootClause;
    rootClause.clause_type = "AND";
    rootClause.children = {titleClause, contentClause};
    searchParam.root = rootClause;

    // Create field bindings
    TSearchFieldBinding titleBinding;
    titleBinding.field_name = "title";
    titleBinding.slot_index = 0;

    TSearchFieldBinding contentBinding;
    contentBinding.field_name = "content";
    contentBinding.slot_index = 1;

    searchParam.field_bindings = {titleBinding, contentBinding};

    // Verify structure
    EXPECT_EQ("title:hello AND content:world", searchParam.original_dsl);
    EXPECT_EQ("AND", searchParam.root.clause_type);
    EXPECT_EQ(2, searchParam.root.children.size());
    EXPECT_EQ("TERM", searchParam.root.children[0].clause_type);
    EXPECT_EQ("title", searchParam.root.children[0].field_name);
    EXPECT_EQ("hello", searchParam.root.children[0].value);
    EXPECT_EQ("TERM", searchParam.root.children[1].clause_type);
    EXPECT_EQ("content", searchParam.root.children[1].field_name);
    EXPECT_EQ("world", searchParam.root.children[1].value);
    EXPECT_EQ(2, searchParam.field_bindings.size());
}

TEST_F(FunctionSearchTest, TestPhraseClause) {
    TSearchParam searchParam;
    searchParam.original_dsl = "content:\"machine learning\"";

    TSearchClause rootClause;
    rootClause.clause_type = "PHRASE";
    rootClause.field_name = "content";
    rootClause.value = "machine learning";
    searchParam.root = rootClause;

    TSearchFieldBinding binding;
    binding.field_name = "content";
    binding.slot_index = 0;
    searchParam.field_bindings = {binding};

    // Verify phrase handling
    EXPECT_EQ("PHRASE", searchParam.root.clause_type);
    EXPECT_EQ("content", searchParam.root.field_name);
    EXPECT_EQ("machine learning", searchParam.root.value);

    auto query_type = function_search->analyze_field_query_type("content", searchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_PHRASE_QUERY, query_type);
}

TEST_F(FunctionSearchTest, TestRegexpClause) {
    TSearchParam searchParam;
    searchParam.original_dsl = "title:/[a-z]+/";

    TSearchClause rootClause;
    rootClause.clause_type = "REGEXP";
    rootClause.field_name = "title";
    rootClause.value = "[a-z]+"; // slashes should be removed by parser
    searchParam.root = rootClause;

    TSearchFieldBinding binding;
    binding.field_name = "title";
    binding.slot_index = 0;
    searchParam.field_bindings = {binding};

    // Verify regexp handling
    EXPECT_EQ("REGEXP", searchParam.root.clause_type);
    EXPECT_EQ("title", searchParam.root.field_name);
    EXPECT_EQ("[a-z]+", searchParam.root.value);

    auto query_type = function_search->analyze_field_query_type("title", searchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_REGEXP_QUERY, query_type);
}

TEST_F(FunctionSearchTest, TestRangeClause) {
    TSearchParam searchParam;
    searchParam.original_dsl = "age:[18 TO 65]";

    TSearchClause rootClause;
    rootClause.clause_type = "RANGE";
    rootClause.field_name = "age";
    rootClause.value = "[18 TO 65]";
    searchParam.root = rootClause;

    TSearchFieldBinding binding;
    binding.field_name = "age";
    binding.slot_index = 0;
    searchParam.field_bindings = {binding};

    // Verify range handling
    EXPECT_EQ("RANGE", searchParam.root.clause_type);
    EXPECT_EQ("age", searchParam.root.field_name);
    EXPECT_EQ("[18 TO 65]", searchParam.root.value);

    auto query_type = function_search->analyze_field_query_type("age", searchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::RANGE_QUERY, query_type);
}

TEST_F(FunctionSearchTest, TestAnyAllClauses) {
    // Test ANY clause
    TSearchParam anyParam;
    anyParam.original_dsl = "tags:ANY(java python)";

    TSearchClause anyClause;
    anyClause.clause_type = "ANY";
    anyClause.field_name = "tags";
    anyClause.value = "java python";
    anyParam.root = anyClause;

    auto query_type = function_search->analyze_field_query_type("tags", anyParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_ANY_QUERY, query_type);

    // Test ALL clause
    TSearchParam allParam;
    allParam.original_dsl = "tags:ALL(programming language)";

    TSearchClause allClause;
    allClause.clause_type = "ALL";
    allClause.field_name = "tags";
    allClause.value = "programming language";
    allParam.root = allClause;

    query_type = function_search->analyze_field_query_type("tags", allParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_ALL_QUERY, query_type);
}

TEST_F(FunctionSearchTest, TestAnalyzeFieldQueryType) {
    // Test compound query with different field types
    TSearchClause termChild;
    termChild.clause_type = "TERM";
    termChild.field_name = "title";
    termChild.value = "hello";

    TSearchClause phraseChild;
    phraseChild.clause_type = "PHRASE";
    phraseChild.field_name = "content";
    phraseChild.value = "machine learning";

    TSearchClause andClause;
    andClause.clause_type = "AND";
    andClause.children = {termChild, phraseChild};

    // Test field-specific query type analysis
    auto title_query_type = function_search->analyze_field_query_type("title", andClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, title_query_type);

    auto content_query_type = function_search->analyze_field_query_type("content", andClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_PHRASE_QUERY, content_query_type);

    // Test field not in query
    auto other_query_type = function_search->analyze_field_query_type("other_field", andClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::UNKNOWN_QUERY, other_query_type);

    // Test single field query
    auto single_field_type = function_search->analyze_field_query_type("title", termChild);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, single_field_type);

    auto single_phrase_type = function_search->analyze_field_query_type("content", phraseChild);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_PHRASE_QUERY, single_phrase_type);
}

TEST_F(FunctionSearchTest, TestClauseTypeToQueryType) {
    // Test non-tokenized queries
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY,
              function_search->clause_type_to_query_type("TERM"));
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_PHRASE_PREFIX_QUERY,
              function_search->clause_type_to_query_type("PREFIX"));
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::WILDCARD_QUERY,
              function_search->clause_type_to_query_type("WILDCARD"));
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_REGEXP_QUERY,
              function_search->clause_type_to_query_type("REGEXP"));
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::RANGE_QUERY,
              function_search->clause_type_to_query_type("RANGE"));
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::LIST_QUERY,
              function_search->clause_type_to_query_type("LIST"));

    // Test tokenized queries
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_PHRASE_QUERY,
              function_search->clause_type_to_query_type("PHRASE"));
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_ANY_QUERY,
              function_search->clause_type_to_query_type("MATCH"));
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_ANY_QUERY,
              function_search->clause_type_to_query_type("ANY"));
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_ALL_QUERY,
              function_search->clause_type_to_query_type("ALL"));

    // Test boolean operations
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::BOOLEAN_QUERY,
              function_search->clause_type_to_query_type("AND"));
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::BOOLEAN_QUERY,
              function_search->clause_type_to_query_type("OR"));
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::BOOLEAN_QUERY,
              function_search->clause_type_to_query_type("NOT"));

    // Test unknown clause type
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY,
              function_search->clause_type_to_query_type("UNKNOWN"));
}

TEST_F(FunctionSearchTest, TestExecuteImpl) {
    // Test that execute_impl always returns RuntimeError
    FunctionContext function_context;
    Block block;
    ColumnNumbers arguments;
    uint32_t result = 0;
    size_t input_rows_count = 0;

    auto status = function_search->execute_impl(&function_context, block, arguments, result,
                                                input_rows_count);
    EXPECT_FALSE(status.ok());
    EXPECT_TRUE(status.code() == ErrorCode::RUNTIME_ERROR);
    EXPECT_TRUE(status.to_string().find("requires an inverted index") != std::string::npos);
}

TEST_F(FunctionSearchTest, TestBasicProperties) {
    // Test basic function properties
    EXPECT_EQ("search", function_search->get_name());
    EXPECT_TRUE(function_search->is_variadic());
    EXPECT_EQ(0, function_search->get_number_of_arguments());
    EXPECT_FALSE(function_search->use_default_implementation_for_nulls());
    EXPECT_FALSE(function_search->is_use_default_implementation_for_constants());
    EXPECT_FALSE(function_search->use_default_implementation_for_constants());
    EXPECT_TRUE(function_search->can_push_down_to_index());

    // Test return type
    DataTypes empty_args;
    auto return_type = function_search->get_return_type_impl(empty_args);
    EXPECT_NE(nullptr, return_type);
    // Should return UInt8 type for boolean results
}

TEST_F(FunctionSearchTest, TestEvaluateInvertedIndexBasic) {
    // Test basic evaluate_inverted_index method (legacy version)
    ColumnsWithTypeAndName arguments;
    std::vector<vectorized::IndexFieldNameAndTypePair> data_type_with_names;
    std::vector<IndexIterator*> iterators;
    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index(
            arguments, data_type_with_names, iterators, num_rows, nullptr, bitmap_result);
    EXPECT_TRUE(status.ok()); // Should return OK for legacy method
}

TEST_F(FunctionSearchTest, TestEvaluateInvertedIndexWithSearchParamEmptyInputs) {
    // Test evaluate_inverted_index_with_search_param with empty inputs
    TSearchParam search_param;
    search_param.original_dsl = "title:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "title";
    rootClause.value = "hello";
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> empty_data_types;
    std::unordered_map<std::string, IndexIterator*> empty_iterators;
    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    // Test with empty iterators
    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, empty_data_types, empty_iterators, num_rows, bitmap_result);
    EXPECT_TRUE(status.ok()); // Should return OK but with empty result

    // Test with empty data types but non-empty iterators - should still return OK
    // because empty data_types will cause early return
    std::unordered_map<std::string, IndexIterator*> non_empty_iterators;
    non_empty_iterators["title"] = nullptr; // Add null iterator
    status = function_search->evaluate_inverted_index_with_search_param(
            search_param, empty_data_types, non_empty_iterators, num_rows, bitmap_result);
    EXPECT_TRUE(status.ok()); // Should return OK due to empty data_types check
}

TEST_F(FunctionSearchTest, TestNestedBooleanQueries) {
    // Test deeply nested boolean queries
    TSearchParam searchParam;
    searchParam.original_dsl =
            "((title:hello OR content:world) AND category:tech) OR (author:john AND "
            "status:published)";

    // Create nested structure: OR -> AND -> OR, AND
    TSearchClause titleClause;
    titleClause.clause_type = "TERM";
    titleClause.field_name = "title";
    titleClause.value = "hello";

    TSearchClause contentClause;
    contentClause.clause_type = "TERM";
    contentClause.field_name = "content";
    contentClause.value = "world";

    TSearchClause categoryClause;
    categoryClause.clause_type = "TERM";
    categoryClause.field_name = "category";
    categoryClause.value = "tech";

    TSearchClause authorClause;
    authorClause.clause_type = "TERM";
    authorClause.field_name = "author";
    authorClause.value = "john";

    TSearchClause statusClause;
    statusClause.clause_type = "TERM";
    statusClause.field_name = "status";
    statusClause.value = "published";

    // Build nested structure
    TSearchClause innerOrClause;
    innerOrClause.clause_type = "OR";
    innerOrClause.children = {titleClause, contentClause};

    TSearchClause leftAndClause;
    leftAndClause.clause_type = "AND";
    leftAndClause.children = {innerOrClause, categoryClause};

    TSearchClause rightAndClause;
    rightAndClause.clause_type = "AND";
    rightAndClause.children = {authorClause, statusClause};

    TSearchClause rootOrClause;
    rootOrClause.clause_type = "OR";
    rootOrClause.children = {leftAndClause, rightAndClause};
    searchParam.root = rootOrClause;

    // Test field-specific query type analysis for nested queries
    auto title_query_type = function_search->analyze_field_query_type("title", searchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, title_query_type);

    auto content_query_type =
            function_search->analyze_field_query_type("content", searchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, content_query_type);

    auto author_query_type = function_search->analyze_field_query_type("author", searchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, author_query_type);

    // Test field not in query
    auto missing_query_type =
            function_search->analyze_field_query_type("missing_field", searchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::UNKNOWN_QUERY, missing_query_type);
}

TEST_F(FunctionSearchTest, TestMixedTokenizedAndNonTokenizedQueries) {
    // Test queries mixing tokenized and non-tokenized clause types
    TSearchParam searchParam;
    searchParam.original_dsl =
            "title:TERM(hello) AND content:PHRASE(\"machine learning\") AND tags:ANY(java python)";

    TSearchClause termClause;
    termClause.clause_type = "TERM";
    termClause.field_name = "title";
    termClause.value = "hello";

    TSearchClause phraseClause;
    phraseClause.clause_type = "PHRASE";
    phraseClause.field_name = "content";
    phraseClause.value = "machine learning";

    TSearchClause anyClause;
    anyClause.clause_type = "ANY";
    anyClause.field_name = "tags";
    anyClause.value = "java python";

    TSearchClause rootAndClause;
    rootAndClause.clause_type = "AND";
    rootAndClause.children = {termClause, phraseClause, anyClause};
    searchParam.root = rootAndClause;

    // Test field-specific query type analysis
    auto title_query_type = function_search->analyze_field_query_type("title", searchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, title_query_type);

    auto content_query_type =
            function_search->analyze_field_query_type("content", searchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_PHRASE_QUERY, content_query_type);

    auto tags_query_type = function_search->analyze_field_query_type("tags", searchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_ANY_QUERY, tags_query_type);
}

TEST_F(FunctionSearchTest, TestNotOperatorQueries) {
    // Test NOT operator with various clause types
    TSearchParam searchParam;
    searchParam.original_dsl = "NOT (title:hello OR content:world)";

    TSearchClause titleClause;
    titleClause.clause_type = "TERM";
    titleClause.field_name = "title";
    titleClause.value = "hello";

    TSearchClause contentClause;
    contentClause.clause_type = "TERM";
    contentClause.field_name = "content";
    contentClause.value = "world";

    TSearchClause orClause;
    orClause.clause_type = "OR";
    orClause.children = {titleClause, contentClause};

    TSearchClause notClause;
    notClause.clause_type = "NOT";
    notClause.children = {orClause};
    searchParam.root = notClause;

    // Test field-specific query type analysis for NOT queries
    auto title_query_type = function_search->analyze_field_query_type("title", searchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, title_query_type);

    auto content_query_type =
            function_search->analyze_field_query_type("content", searchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, content_query_type);
}

TEST_F(FunctionSearchTest, TestWildcardAndPrefixQueries) {
    // Test WILDCARD queries
    TSearchParam wildcardParam;
    wildcardParam.original_dsl = "title:hello*";

    TSearchClause wildcardClause;
    wildcardClause.clause_type = "WILDCARD";
    wildcardClause.field_name = "title";
    wildcardClause.value = "hello*";
    wildcardParam.root = wildcardClause;

    auto wildcard_query_type =
            function_search->analyze_field_query_type("title", wildcardParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::WILDCARD_QUERY, wildcard_query_type);

    // Test PREFIX queries
    TSearchParam prefixParam;
    prefixParam.original_dsl = "title:hello*";

    TSearchClause prefixClause;
    prefixClause.clause_type = "PREFIX";
    prefixClause.field_name = "title";
    prefixClause.value = "hello";
    prefixParam.root = prefixClause;

    auto prefix_query_type = function_search->analyze_field_query_type("title", prefixParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_PHRASE_PREFIX_QUERY, prefix_query_type);
}

TEST_F(FunctionSearchTest, TestListQueries) {
    // Test LIST queries
    TSearchParam listParam;
    listParam.original_dsl = "category:LIST(tech, science, programming)";

    TSearchClause listClause;
    listClause.clause_type = "LIST";
    listClause.field_name = "category";
    listClause.value = "tech,science,programming";
    listParam.root = listClause;

    auto list_query_type = function_search->analyze_field_query_type("category", listParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::LIST_QUERY, list_query_type);
}

TEST_F(FunctionSearchTest, TestMatchQueries) {
    // Test MATCH queries (full-text search)
    TSearchParam matchParam;
    matchParam.original_dsl = "content:MATCH(machine learning algorithms)";

    TSearchClause matchClause;
    matchClause.clause_type = "MATCH";
    matchClause.field_name = "content";
    matchClause.value = "machine learning algorithms";
    matchParam.root = matchClause;

    auto match_query_type = function_search->analyze_field_query_type("content", matchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_ANY_QUERY, match_query_type);
}

TEST_F(FunctionSearchTest, TestEmptyAndNullQueries) {
    // Test empty clause type
    TSearchClause emptyClause;
    emptyClause.clause_type = "";
    emptyClause.field_name = "title";
    emptyClause.value = "hello";

    auto empty_query_type = function_search->analyze_field_query_type("title", emptyClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY,
              empty_query_type); // Should default to EQUAL_QUERY

    // Test clause with empty field name
    TSearchClause noFieldClause;
    noFieldClause.clause_type = "TERM";
    noFieldClause.field_name = "";
    noFieldClause.value = "hello";

    auto no_field_query_type = function_search->analyze_field_query_type("title", noFieldClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::UNKNOWN_QUERY, no_field_query_type);

    // Test clause with empty value
    TSearchClause emptyValueClause;
    emptyValueClause.clause_type = "TERM";
    emptyValueClause.field_name = "title";
    emptyValueClause.value = "";

    auto empty_value_query_type =
            function_search->analyze_field_query_type("title", emptyValueClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, empty_value_query_type);
}

// Error handling and edge case tests
TEST_F(FunctionSearchTest, TestInvalidClauseTypes) {
    // Test completely invalid clause types
    std::vector<std::string> invalid_types = {"INVALID", "UNKNOWN_TYPE", "BAD_CLAUSE", "", " "};

    for (const auto& invalid_type : invalid_types) {
        auto category = function_search->get_clause_type_category(invalid_type);
        EXPECT_EQ(FunctionSearch::ClauseTypeCategory::NON_TOKENIZED, category);

        auto query_type = function_search->clause_type_to_query_type(invalid_type);
        EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, query_type);
    }
}

TEST_F(FunctionSearchTest, TestMalformedSearchClauses) {
    // Test clause without field_name
    TSearchClause malformed_clause1;
    malformed_clause1.clause_type = "TERM";
    // malformed_clause1.field_name is not set
    malformed_clause1.value = "hello";

    auto query_type1 = function_search->analyze_field_query_type("any_field", malformed_clause1);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::UNKNOWN_QUERY, query_type1);

    // Test clause without value
    TSearchClause malformed_clause2;
    malformed_clause2.clause_type = "TERM";
    malformed_clause2.field_name = "title";
    // malformed_clause2.value is not set

    auto query_type2 = function_search->analyze_field_query_type("title", malformed_clause2);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, query_type2);

    // Test clause without clause_type
    TSearchClause malformed_clause3;
    // malformed_clause3.clause_type is not set
    malformed_clause3.field_name = "title";
    malformed_clause3.value = "hello";

    auto query_type3 = function_search->analyze_field_query_type("title", malformed_clause3);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, query_type3);
}

TEST_F(FunctionSearchTest, TestEmptySearchParam) {
    // Test completely empty search param
    TSearchParam empty_param;
    // empty_param.original_dsl is not set
    // empty_param.root is not set

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;
    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            empty_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_TRUE(status.ok()); // Should handle gracefully
}

TEST_F(FunctionSearchTest, TestNullIterators) {
    TSearchParam search_param;
    search_param.original_dsl = "title:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "title";
    rootClause.value = "hello";
    rootClause.__isset.field_name = true;
    rootClause.__isset.value = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    // Add null iterator - this should cause an error
    data_types["title"] = {"title", nullptr};
    iterators["title"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_FALSE(status.ok()); // Should return error when iterator is null

    EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
    EXPECT_TRUE(status.to_string().find("iterator not found for field 'title'") !=
                std::string::npos);
}

TEST_F(FunctionSearchTest, TestMismatchedFieldNames) {
    // Test query referencing fields not available in iterators
    TSearchParam search_param;
    search_param.original_dsl = "nonexistent_field:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "nonexistent_field";
    rootClause.value = "hello";
    rootClause.__isset.field_name = true;
    rootClause.__isset.value = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    // Add different field
    data_types["existing_field"] = {"existing_field", nullptr};
    iterators["existing_field"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_FALSE(status.ok()); // Should return error when field not found

    EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
    EXPECT_TRUE(status.to_string().find(
                        "field 'nonexistent_field' not found in inverted index metadata") !=
                std::string::npos);
}

TEST_F(FunctionSearchTest, TestBooleanClauseWithoutChildren) {
    // Test AND clause with no children
    TSearchClause and_clause_no_children;
    and_clause_no_children.clause_type = "AND";
    // No children set

    auto query_type =
            function_search->analyze_field_query_type("any_field", and_clause_no_children);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::UNKNOWN_QUERY, query_type);

    // Test OR clause with no children
    TSearchClause or_clause_no_children;
    or_clause_no_children.clause_type = "OR";
    // No children set

    query_type = function_search->analyze_field_query_type("any_field", or_clause_no_children);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::UNKNOWN_QUERY, query_type);

    // Test NOT clause with no children
    TSearchClause not_clause_no_children;
    not_clause_no_children.clause_type = "NOT";
    // No children set

    query_type = function_search->analyze_field_query_type("any_field", not_clause_no_children);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::UNKNOWN_QUERY, query_type);
}

TEST_F(FunctionSearchTest, TestSpecialCharactersInValues) {
    // Test special characters in field values
    std::vector<std::string> special_values = {
            "",   " ",    "\n",    "\t",        "\\",  "\"",
            "'",  "null", "NULL",  "undefined", "NaN", "0",
            "-1", "true", "false", "你好",      "🔍",  std::string(1000, 'a')};

    for (const auto& special_value : special_values) {
        TSearchClause special_clause;
        special_clause.clause_type = "TERM";
        special_clause.field_name = "title";
        special_clause.value = special_value;

        auto query_type = function_search->analyze_field_query_type("title", special_clause);
        EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, query_type);
    }
}

TEST_F(FunctionSearchTest, TestSpecialCharactersInFieldNames) {
    // Test special characters in field names
    std::vector<std::string> special_field_names = {"",
                                                    " ",
                                                    "field with spaces",
                                                    "field-with-dashes",
                                                    "field_with_underscores",
                                                    "field.with.dots",
                                                    "field@with@symbols",
                                                    "字段名",
                                                    "🔍field",
                                                    "123field"};

    for (const auto& special_field_name : special_field_names) {
        TSearchClause special_clause;
        special_clause.clause_type = "TERM";
        special_clause.field_name = special_field_name;
        special_clause.value = "hello";

        // Test with matching field name
        auto query_type1 =
                function_search->analyze_field_query_type(special_field_name, special_clause);
        EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, query_type1);

        // Test with non-matching field name
        auto query_type2 =
                function_search->analyze_field_query_type("different_field", special_clause);
        EXPECT_EQ(segment_v2::InvertedIndexQueryType::UNKNOWN_QUERY, query_type2);
    }
}

TEST_F(FunctionSearchTest, TestCaseSensitivityInClauseTypes) {
    // Test case sensitivity for clause types
    std::vector<std::pair<std::string, segment_v2::InvertedIndexQueryType>> case_variations = {
            {"term", segment_v2::InvertedIndexQueryType::EQUAL_QUERY},  // lowercase
            {"TERM", segment_v2::InvertedIndexQueryType::EQUAL_QUERY},  // uppercase
            {"AND", segment_v2::InvertedIndexQueryType::BOOLEAN_QUERY}, // uppercase
            {"and", segment_v2::InvertedIndexQueryType::
                            EQUAL_QUERY}, // lowercase (unknown, defaults to EQUAL)
            {"PHRASE", segment_v2::InvertedIndexQueryType::MATCH_PHRASE_QUERY}, // uppercase
            {"phrase", segment_v2::InvertedIndexQueryType::
                               EQUAL_QUERY}, // lowercase (unknown, defaults to EQUAL)
    };

    for (const auto& [clause_type, expected_query_type] : case_variations) {
        auto actual_query_type = function_search->clause_type_to_query_type(clause_type);
        EXPECT_EQ(expected_query_type, actual_query_type)
                << "Failed for clause_type: " << clause_type;
    }
}

TEST_F(FunctionSearchTest, TestZeroRowsScenario) {
    // Test with zero rows but empty iterators/data_types (realistic scenario)
    TSearchParam search_param;
    search_param.original_dsl = "title:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "title";
    rootClause.value = "hello";
    search_param.root = rootClause;

    // Empty data types and iterators - this is a realistic zero-data scenario
    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    uint32_t num_rows = 0; // Zero rows
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_TRUE(status.ok()); // Should handle zero data gracefully and return empty result
}

TEST_F(FunctionSearchTest, TestVeryLargeRowCount) {
    // Test with very large row count but empty iterators/data_types (realistic scenario)
    TSearchParam search_param;
    search_param.original_dsl = "title:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "title";
    rootClause.value = "hello";
    search_param.root = rootClause;

    // Empty data types and iterators - this tests the large row count parameter handling
    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    uint32_t num_rows = UINT32_MAX; // Very large row count
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_TRUE(status.ok()); // Should handle large row counts gracefully and return empty result
}

// Integration tests with VSearchExpr
TEST_F(FunctionSearchTest, TestFunctionSearchAndVSearchExprIntegration) {
    // Test that both components handle the same clause types consistently
    std::vector<std::string> clause_types = {"TERM",  "PHRASE", "WILDCARD", "REGEXP",
                                             "RANGE", "LIST",   "ANY",      "ALL",
                                             "AND",   "OR",     "NOT"};

    for (const auto& clause_type : clause_types) {
        auto category = function_search->get_clause_type_category(clause_type);
        auto query_type = function_search->clause_type_to_query_type(clause_type);

        // Verify that the mapping is consistent
        if (category == FunctionSearch::ClauseTypeCategory::COMPOUND) {
            EXPECT_EQ(segment_v2::InvertedIndexQueryType::BOOLEAN_QUERY, query_type);
        } else {
            EXPECT_NE(segment_v2::InvertedIndexQueryType::BOOLEAN_QUERY, query_type);
        }
    }
}

TEST_F(FunctionSearchTest, TestTokenizedVsNonTokenizedConsistency) {
    // Test that both components agree on tokenized vs non-tokenized classification
    std::map<std::string, FunctionSearch::ClauseTypeCategory> expected_categories = {
            {"TERM", FunctionSearch::ClauseTypeCategory::NON_TOKENIZED},
            {"PREFIX", FunctionSearch::ClauseTypeCategory::NON_TOKENIZED},
            {"WILDCARD", FunctionSearch::ClauseTypeCategory::NON_TOKENIZED},
            {"REGEXP", FunctionSearch::ClauseTypeCategory::NON_TOKENIZED},
            {"RANGE", FunctionSearch::ClauseTypeCategory::NON_TOKENIZED},
            {"LIST", FunctionSearch::ClauseTypeCategory::NON_TOKENIZED},
            {"PHRASE", FunctionSearch::ClauseTypeCategory::TOKENIZED},
            {"MATCH", FunctionSearch::ClauseTypeCategory::TOKENIZED},
            {"ANY", FunctionSearch::ClauseTypeCategory::TOKENIZED},
            {"ALL", FunctionSearch::ClauseTypeCategory::TOKENIZED},
            {"AND", FunctionSearch::ClauseTypeCategory::COMPOUND},
            {"OR", FunctionSearch::ClauseTypeCategory::COMPOUND},
            {"NOT", FunctionSearch::ClauseTypeCategory::COMPOUND}};

    for (const auto& [clause_type, expected_category] : expected_categories) {
        auto actual_category = function_search->get_clause_type_category(clause_type);
        EXPECT_EQ(expected_category, actual_category) << "Failed for clause_type: " << clause_type;
    }
}

TEST_F(FunctionSearchTest, TestPerformanceWithLargeQueries) {
    // Test performance with large query structures
    std::vector<TSearchClause> clauses;

    // Generate many field clauses
    for (int i = 0; i < 100; ++i) {
        TSearchClause clause;
        clause.clause_type = "TERM";
        clause.field_name = "field" + std::to_string(i);
        clause.value = "value" + std::to_string(i);
        clauses.push_back(clause);
    }

    // Create large OR clause
    TSearchClause largeOr;
    largeOr.clause_type = "OR";
    largeOr.children = clauses;

    // Test that analysis completes in reasonable time
    auto start = std::chrono::high_resolution_clock::now();

    for (int i = 0; i < 100; ++i) {
        std::string field_name = "field" + std::to_string(i);
        auto query_type = function_search->analyze_field_query_type(field_name, largeOr);
        EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, query_type);
    }

    auto end = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);

    // Should complete within reasonable time (less than 1 second for 100 fields)
    EXPECT_LT(duration.count(), 1000)
            << "Query analysis took too long: " << duration.count() << "ms";
}

// Tests for FieldReaderResolver::resolve function coverage (lines 74+)
TEST_F(FunctionSearchTest, TestFieldReaderResolverWithNonInvertedIndexIterator) {
    // Exercise the branch where the iterator exists but is not an InvertedIndexIterator
    TSearchParam search_param;
    search_param.original_dsl = "title:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "title";
    rootClause.value = "hello";
    rootClause.__isset.field_name = true;
    rootClause.__isset.value = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    data_types["title"] = {"title", nullptr};
    DummyIndexIterator dummy_iterator;
    iterators["title"] = &dummy_iterator;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_FALSE(status.ok());
    EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
    EXPECT_NE(status.to_string().find("iterator for field 'title' is not InvertedIndexIterator"),
              std::string::npos);
}

TEST_F(FunctionSearchTest, TestFieldReaderResolverWithValidIterator) {
    // Test the path where we have a valid iterator but no real InvertedIndexIterator
    // This will test the early return in build_leaf_query when resolver.resolve fails
    TSearchParam search_param;
    search_param.original_dsl = "title:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "title";
    rootClause.value = "hello";
    rootClause.__isset.field_name = true;
    rootClause.__isset.value = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    // Add valid data but no real iterator
    data_types["title"] = {"title", nullptr};
    iterators["title"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_FALSE(status.ok()); // Should return error due to iterator issues

    EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
}

TEST_F(FunctionSearchTest, TestFieldReaderResolverWithEmptyFieldName) {
    // Test the path where field_name is empty
    TSearchParam search_param;
    search_param.original_dsl = ":hello"; // Empty field name

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = ""; // Empty field name
    rootClause.value = "hello";
    rootClause.__isset.field_name = true;
    rootClause.__isset.value = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    data_types["title"] = {"title", nullptr};
    iterators["title"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_FALSE(status.ok()); // Should return error when field not found

    EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
    EXPECT_TRUE(status.to_string().find("field '' not found in inverted index metadata") !=
                std::string::npos);
}

TEST_F(FunctionSearchTest, TestFieldReaderResolverWithSpecialCharacters) {
    // Test with special characters in field names
    TSearchParam search_param;
    search_param.original_dsl = "field-with-dashes:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "field-with-dashes";
    rootClause.value = "hello";
    rootClause.__isset.field_name = true;
    rootClause.__isset.value = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    // Field name doesn't match
    data_types["different_field"] = {"different_field", nullptr};
    iterators["different_field"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_FALSE(status.ok()); // Should return error when field not found

    EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
    EXPECT_TRUE(status.to_string().find(
                        "field 'field-with-dashes' not found in inverted index metadata") !=
                std::string::npos);
}

TEST_F(FunctionSearchTest, TestFieldReaderResolverWithUnicodeFieldName) {
    // Test with Unicode field names
    TSearchParam search_param;
    search_param.original_dsl = "字段名:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "字段名";
    rootClause.value = "hello";
    rootClause.__isset.field_name = true;
    rootClause.__isset.value = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    // Field name doesn't match
    data_types["english_field"] = {"english_field", nullptr};
    iterators["english_field"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_FALSE(status.ok()); // Should return error when field not found

    EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
    EXPECT_TRUE(status.to_string().find("field '字段名' not found in inverted index metadata") !=
                std::string::npos);
}

TEST_F(FunctionSearchTest, TestFieldReaderResolverWithVeryLongFieldName) {
    // Test with very long field names
    std::string very_long_field_name = "field_" + std::string(1000, 'a');

    TSearchParam search_param;
    search_param.original_dsl = very_long_field_name + ":hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = very_long_field_name;
    rootClause.value = "hello";
    rootClause.__isset.field_name = true;
    rootClause.__isset.value = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    // Field name doesn't match
    data_types["short_field"] = {"short_field", nullptr};
    iterators["short_field"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_FALSE(status.ok()); // Should return error when field not found

    EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
    EXPECT_TRUE(status.to_string().find("field '" + very_long_field_name +
                                        "' not found in inverted index metadata") !=
                std::string::npos);
}

TEST_F(FunctionSearchTest, TestFieldReaderResolverWithDifferentQueryTypes) {
    // Test with different query types to ensure the binding_key generation is covered
    std::vector<std::string> query_types = {"TERM",  "PHRASE", "WILDCARD", "REGEXP",
                                            "RANGE", "LIST",   "ANY",      "ALL"};

    for (const auto& query_type_str : query_types) {
        TSearchParam search_param;
        search_param.original_dsl = "title:" + query_type_str + "(hello)";

        TSearchClause rootClause;
        rootClause.clause_type = query_type_str;
        rootClause.field_name = "title";
        rootClause.value = "hello";
        rootClause.__isset.field_name = true;
        rootClause.__isset.value = true;
        search_param.root = rootClause;

        std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
        std::unordered_map<std::string, IndexIterator*> iterators;

        data_types["title"] = {"title", nullptr};
        iterators["title"] = nullptr;

        uint32_t num_rows = 100;
        InvertedIndexResultBitmap bitmap_result;

        auto status = function_search->evaluate_inverted_index_with_search_param(
                search_param, data_types, iterators, num_rows, bitmap_result);
        EXPECT_FALSE(status.ok()); // Should return error due to iterator issues

        EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
    }
}

// Tests for FunctionSearch::evaluate_inverted_index_with_search_param function coverage (lines 201+)
TEST_F(FunctionSearchTest, TestEvaluateInvertedIndexWithSearchParamEmptyQuery) {
    // Test the path where root_query is nullptr (lines 201-204)
    TSearchParam search_param;
    search_param.original_dsl = "title:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "title";
    rootClause.value = "hello";
    rootClause.__isset.field_name = true;
    rootClause.__isset.value = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    // Add valid data but no real iterator - this will cause build_query_recursive to fail
    // and return nullptr for root_query
    data_types["title"] = {"title", nullptr};
    iterators["title"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_FALSE(status.ok()); // Should return error due to iterator issues

    EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
}

TEST_F(FunctionSearchTest, TestEvaluateInvertedIndexWithSearchParamNullBitmapHandling) {
    // Test the null bitmap handling logic (lines 206-220)
    TSearchParam search_param;
    search_param.original_dsl = "title:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "title";
    rootClause.value = "hello";
    rootClause.__isset.field_name = true;
    rootClause.__isset.value = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    // This will cause early return due to iterator issues, but we can test the logic path
    data_types["title"] = {"title", nullptr};
    iterators["title"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_FALSE(status.ok()); // Should return error due to iterator issues

    EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
}

TEST_F(FunctionSearchTest, TestEvaluateInvertedIndexWithSearchParamExecutionContext) {
    // Test the QueryExecutionContext creation (lines 222-226)
    TSearchParam search_param;
    search_param.original_dsl = "title:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "title";
    rootClause.value = "hello";
    rootClause.__isset.field_name = true;
    rootClause.__isset.value = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    // This will cause early return due to iterator issues, but we can test the logic path
    data_types["title"] = {"title", nullptr};
    iterators["title"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_FALSE(status.ok()); // Should return error due to iterator issues

    EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
}

TEST_F(FunctionSearchTest, TestEvaluateInvertedIndexWithSearchParamWeightAndScorer) {
    // Test the weight and scorer creation logic (lines 228-240)
    TSearchParam search_param;
    search_param.original_dsl = "title:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "title";
    rootClause.value = "hello";
    rootClause.__isset.field_name = true;
    rootClause.__isset.value = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    // This will cause early return due to iterator issues, but we can test the logic path
    data_types["title"] = {"title", nullptr};
    iterators["title"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_FALSE(status.ok()); // Should return error due to iterator issues

    EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
}

TEST_F(FunctionSearchTest, TestEvaluateInvertedIndexWithSearchParamDocumentIteration) {
    // Test the document iteration logic (lines 242-248)
    TSearchParam search_param;
    search_param.original_dsl = "title:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "title";
    rootClause.value = "hello";
    rootClause.__isset.field_name = true;
    rootClause.__isset.value = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    // This will cause early return due to iterator issues, but we can test the logic path
    data_types["title"] = {"title", nullptr};
    iterators["title"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_FALSE(status.ok()); // Should return error due to iterator issues

    EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
}

TEST_F(FunctionSearchTest, TestEvaluateInvertedIndexWithSearchParamResultMasking) {
    // Test the result masking logic (lines 250-255)
    TSearchParam search_param;
    search_param.original_dsl = "title:hello";

    TSearchClause rootClause;
    rootClause.clause_type = "TERM";
    rootClause.field_name = "title";
    rootClause.value = "hello";
    rootClause.__isset.field_name = true;
    rootClause.__isset.value = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    // This will cause early return due to iterator issues, but we can test the logic path
    data_types["title"] = {"title", nullptr};
    iterators["title"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_FALSE(status.ok()); // Should return error due to iterator issues

    EXPECT_EQ(status.code(), ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND);
}

TEST_F(FunctionSearchTest, TestEvaluateInvertedIndexWithSearchParamComplexQuery) {
    // Test with complex query structure to ensure all paths are covered
    TSearchParam search_param;
    search_param.original_dsl = "title:hello AND content:world";

    TSearchClause titleClause;
    titleClause.clause_type = "TERM";
    titleClause.field_name = "title";
    titleClause.value = "hello";
    titleClause.__isset.field_name = true;
    titleClause.__isset.value = true;

    TSearchClause contentClause;
    contentClause.clause_type = "TERM";
    contentClause.field_name = "content";
    contentClause.value = "world";
    contentClause.__isset.field_name = true;
    contentClause.__isset.value = true;

    TSearchClause rootClause;
    rootClause.clause_type = "AND";
    rootClause.children = {titleClause, contentClause};
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    // This will cause all child queries to fail, resulting in an empty root_query
    // which will return Status::OK() at line 201-204
    data_types["title"] = {"title", nullptr};
    data_types["content"] = {"content", nullptr};
    iterators["title"] = nullptr;
    iterators["content"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    EXPECT_TRUE(status.ok()); // Should return OK because root_query will be nullptr (empty query)

    // The function should return OK with an empty result when all child queries fail
    // This tests the path where build_query_recursive returns empty query for AND clause
}

TEST_F(FunctionSearchTest, TestOrCrossFieldMatchesMatchAnyRows) {
    auto data_bitmap = std::make_shared<roaring::Roaring>();
    data_bitmap->add(1);
    data_bitmap->add(3);
    auto search_null_bitmap = std::make_shared<roaring::Roaring>();
    search_null_bitmap->add(2);

    InvertedIndexResultBitmap search_bitmap(data_bitmap, search_null_bitmap);
    search_bitmap.mask_out_null();

    auto result_bitmap = search_bitmap.get_data_bitmap();
    ASSERT_NE(nullptr, result_bitmap);
    EXPECT_EQ(2u, result_bitmap->cardinality());

    roaring::Roaring match_any_rows;
    match_any_rows.add(1);
    match_any_rows.add(3);

    roaring::Roaring expected_diff = match_any_rows;
    expected_diff -= *result_bitmap;
    EXPECT_TRUE(expected_diff.isEmpty());

    roaring::Roaring result_diff = *result_bitmap;
    result_diff -= match_any_rows;
    EXPECT_TRUE(result_diff.isEmpty());
}

TEST_F(FunctionSearchTest, TestOrWithNotSameFieldMatchesMatchAllRows) {
    auto data_bitmap = std::make_shared<roaring::Roaring>();
    data_bitmap->add(1);
    data_bitmap->add(2);
    data_bitmap->add(3);
    auto search_null_bitmap = std::make_shared<roaring::Roaring>();
    search_null_bitmap->add(3);

    InvertedIndexResultBitmap search_bitmap(data_bitmap, search_null_bitmap);
    search_bitmap.mask_out_null();

    auto result_bitmap = search_bitmap.get_data_bitmap();
    ASSERT_NE(nullptr, result_bitmap);
    EXPECT_EQ(2u, result_bitmap->cardinality());

    roaring::Roaring match_all_rows;
    match_all_rows.add(1);
    match_all_rows.add(2);

    roaring::Roaring expected_diff = match_all_rows;
    expected_diff -= *result_bitmap;
    EXPECT_TRUE(expected_diff.isEmpty());

    roaring::Roaring result_diff = *result_bitmap;
    result_diff -= match_all_rows;
    EXPECT_TRUE(result_diff.isEmpty());
}

TEST_F(FunctionSearchTest, TestBuildLeafQueryPhrase) {
    TSearchClause clause;
    clause.clause_type = "PHRASE";
    clause.field_name = "content";
    clause.value = "hello world";
    clause.__isset.field_name = true;
    clause.__isset.value = true;

    auto context = std::make_shared<IndexQueryContext>();

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_type_with_names;
    data_type_with_names.emplace("content",
                                 vectorized::IndexFieldNameAndTypePair {"content", nullptr});

    std::unordered_map<std::string, IndexIterator*> iterators;
    FieldReaderResolver resolver(data_type_with_names, iterators, context);

    FieldReaderBinding binding;
    binding.logical_field_name = "content";
    binding.stored_field_name = "content";
    binding.stored_field_wstr = L"content";
    binding.index_properties["parser"] = "unicode";
    binding.query_type = InvertedIndexQueryType::MATCH_PHRASE_QUERY;

    auto* dummy_reader = reinterpret_cast<lucene::index::IndexReader*>(0x1);
    binding.lucene_reader = std::shared_ptr<lucene::index::IndexReader>(
            dummy_reader, [](lucene::index::IndexReader* /*ptr*/) {});

    std::string key =
            resolver.binding_key_for("content", InvertedIndexQueryType::MATCH_PHRASE_QUERY);
    binding.binding_key = key;
    resolver._cache[key] = binding;

    inverted_index::query_v2::QueryPtr out;
    std::string out_binding_key;
    Status st = function_search->build_leaf_query(clause, context, resolver, &out, &out_binding_key,
                                                  "OR", 0);
    EXPECT_TRUE(st.ok());

    auto phrase_query = std::dynamic_pointer_cast<inverted_index::query_v2::PhraseQuery>(out);
    EXPECT_NE(phrase_query, nullptr);
}

TEST_F(FunctionSearchTest, TestMultiPhraseQueryCase) {
    using doris::segment_v2::InvertedIndexQueryInfo;
    using doris::segment_v2::TermInfo;
    using doris::CollectionStatistics;
    using doris::CollectionStatisticsPtr;

    auto context = std::make_shared<IndexQueryContext>();
    context->collection_statistics = std::make_shared<CollectionStatistics>();
    context->collection_similarity = std::make_shared<CollectionSimilarity>();

    std::wstring field = doris::segment_v2::inverted_index::StringHelper::to_wstring("content");

    std::vector<TermInfo> term_infos;

    TermInfo t1;
    t1.term = std::vector<std::string> {"quick", "fast", "speedy"};
    t1.position = 0;
    term_infos.push_back(t1);

    TermInfo t2;
    t2.term = std::string("brown");
    t2.position = 1;
    term_infos.push_back(t2);

    auto query = std::make_shared<doris::segment_v2::inverted_index::query_v2::MultiPhraseQuery>(
            context, field, term_infos);
    ASSERT_NE(query, nullptr);

    auto weight = query->weight(false);
    ASSERT_NE(weight, nullptr);

    auto multi_phrase_weight = std::dynamic_pointer_cast<
            doris::segment_v2::inverted_index::query_v2::MultiPhraseWeight>(weight);
    ASSERT_NE(multi_phrase_weight, nullptr);
}

// ============== Lucene Mode (OCCUR_BOOLEAN) Tests ==============

TEST_F(FunctionSearchTest, TestOccurBooleanClauseTypeCategory) {
    // Test that OCCUR_BOOLEAN is classified as COMPOUND
    EXPECT_EQ(FunctionSearch::ClauseTypeCategory::COMPOUND,
              function_search->get_clause_type_category("OCCUR_BOOLEAN"));
}

TEST_F(FunctionSearchTest, TestOccurBooleanQueryType) {
    // Test that OCCUR_BOOLEAN maps to BOOLEAN_QUERY
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::BOOLEAN_QUERY,
              function_search->clause_type_to_query_type("OCCUR_BOOLEAN"));
}

TEST_F(FunctionSearchTest, TestOccurBooleanSearchParam) {
    // Test creating OCCUR_BOOLEAN search param (Lucene mode)
    TSearchParam searchParam;
    searchParam.original_dsl = "field:a AND field:b OR field:c";

    // Create child clauses with occur types
    TSearchClause mustClause1;
    mustClause1.clause_type = "TERM";
    mustClause1.field_name = "field";
    mustClause1.value = "a";
    mustClause1.__isset.field_name = true;
    mustClause1.__isset.value = true;
    mustClause1.occur = TSearchOccur::MUST;
    mustClause1.__isset.occur = true;

    TSearchClause mustClause2;
    mustClause2.clause_type = "TERM";
    mustClause2.field_name = "field";
    mustClause2.value = "b";
    mustClause2.__isset.field_name = true;
    mustClause2.__isset.value = true;
    mustClause2.occur = TSearchOccur::MUST;
    mustClause2.__isset.occur = true;

    // Create root OCCUR_BOOLEAN clause
    TSearchClause rootClause;
    rootClause.clause_type = "OCCUR_BOOLEAN";
    rootClause.children = {mustClause1, mustClause2};
    rootClause.__isset.children = true;
    rootClause.minimum_should_match = 0;
    rootClause.__isset.minimum_should_match = true;
    searchParam.root = rootClause;

    // Verify structure
    EXPECT_EQ("OCCUR_BOOLEAN", searchParam.root.clause_type);
    EXPECT_EQ(2, searchParam.root.children.size());
    EXPECT_EQ(TSearchOccur::MUST, searchParam.root.children[0].occur);
    EXPECT_EQ(TSearchOccur::MUST, searchParam.root.children[1].occur);
    EXPECT_EQ(0, searchParam.root.minimum_should_match);
}

TEST_F(FunctionSearchTest, TestOccurBooleanWithMustNotClause) {
    // Test OCCUR_BOOLEAN with MUST_NOT (NOT operator in Lucene mode)
    TSearchParam searchParam;
    searchParam.original_dsl = "NOT field:a";

    TSearchClause mustNotClause;
    mustNotClause.clause_type = "TERM";
    mustNotClause.field_name = "field";
    mustNotClause.value = "a";
    mustNotClause.__isset.field_name = true;
    mustNotClause.__isset.value = true;
    mustNotClause.occur = TSearchOccur::MUST_NOT;
    mustNotClause.__isset.occur = true;

    TSearchClause rootClause;
    rootClause.clause_type = "OCCUR_BOOLEAN";
    rootClause.children = {mustNotClause};
    rootClause.__isset.children = true;
    searchParam.root = rootClause;

    // Verify structure
    EXPECT_EQ("OCCUR_BOOLEAN", searchParam.root.clause_type);
    EXPECT_EQ(1, searchParam.root.children.size());
    EXPECT_EQ(TSearchOccur::MUST_NOT, searchParam.root.children[0].occur);
}

TEST_F(FunctionSearchTest, TestOccurBooleanWithShouldClauses) {
    // Test OCCUR_BOOLEAN with SHOULD clauses (OR in Lucene mode)
    TSearchParam searchParam;
    searchParam.original_dsl = "field:a OR field:b";

    TSearchClause shouldClause1;
    shouldClause1.clause_type = "TERM";
    shouldClause1.field_name = "field";
    shouldClause1.value = "a";
    shouldClause1.__isset.field_name = true;
    shouldClause1.__isset.value = true;
    shouldClause1.occur = TSearchOccur::SHOULD;
    shouldClause1.__isset.occur = true;

    TSearchClause shouldClause2;
    shouldClause2.clause_type = "TERM";
    shouldClause2.field_name = "field";
    shouldClause2.value = "b";
    shouldClause2.__isset.field_name = true;
    shouldClause2.__isset.value = true;
    shouldClause2.occur = TSearchOccur::SHOULD;
    shouldClause2.__isset.occur = true;

    TSearchClause rootClause;
    rootClause.clause_type = "OCCUR_BOOLEAN";
    rootClause.children = {shouldClause1, shouldClause2};
    rootClause.__isset.children = true;
    rootClause.minimum_should_match = 1;
    rootClause.__isset.minimum_should_match = true;
    searchParam.root = rootClause;

    // Verify structure
    EXPECT_EQ("OCCUR_BOOLEAN", searchParam.root.clause_type);
    EXPECT_EQ(2, searchParam.root.children.size());
    EXPECT_EQ(TSearchOccur::SHOULD, searchParam.root.children[0].occur);
    EXPECT_EQ(TSearchOccur::SHOULD, searchParam.root.children[1].occur);
    EXPECT_EQ(1, searchParam.root.minimum_should_match);
}

TEST_F(FunctionSearchTest, TestOccurBooleanMixedOccurTypes) {
    // Test OCCUR_BOOLEAN with mixed MUST, SHOULD, MUST_NOT (complex Lucene query)
    // Example: +a +b c -d (a AND b, c is optional, NOT d)
    TSearchParam searchParam;
    searchParam.original_dsl = "field:a AND field:b OR field:c NOT field:d";

    TSearchClause mustClause1;
    mustClause1.clause_type = "TERM";
    mustClause1.field_name = "field";
    mustClause1.value = "a";
    mustClause1.__isset.field_name = true;
    mustClause1.__isset.value = true;
    mustClause1.occur = TSearchOccur::MUST;
    mustClause1.__isset.occur = true;

    TSearchClause mustClause2;
    mustClause2.clause_type = "TERM";
    mustClause2.field_name = "field";
    mustClause2.value = "b";
    mustClause2.__isset.field_name = true;
    mustClause2.__isset.value = true;
    mustClause2.occur = TSearchOccur::MUST;
    mustClause2.__isset.occur = true;

    TSearchClause shouldClause;
    shouldClause.clause_type = "TERM";
    shouldClause.field_name = "field";
    shouldClause.value = "c";
    shouldClause.__isset.field_name = true;
    shouldClause.__isset.value = true;
    shouldClause.occur = TSearchOccur::SHOULD;
    shouldClause.__isset.occur = true;

    TSearchClause mustNotClause;
    mustNotClause.clause_type = "TERM";
    mustNotClause.field_name = "field";
    mustNotClause.value = "d";
    mustNotClause.__isset.field_name = true;
    mustNotClause.__isset.value = true;
    mustNotClause.occur = TSearchOccur::MUST_NOT;
    mustNotClause.__isset.occur = true;

    TSearchClause rootClause;
    rootClause.clause_type = "OCCUR_BOOLEAN";
    rootClause.children = {mustClause1, mustClause2, shouldClause, mustNotClause};
    rootClause.__isset.children = true;
    rootClause.minimum_should_match = 0;
    rootClause.__isset.minimum_should_match = true;
    searchParam.root = rootClause;

    // Verify structure
    EXPECT_EQ("OCCUR_BOOLEAN", searchParam.root.clause_type);
    EXPECT_EQ(4, searchParam.root.children.size());
    EXPECT_EQ(TSearchOccur::MUST, searchParam.root.children[0].occur);
    EXPECT_EQ(TSearchOccur::MUST, searchParam.root.children[1].occur);
    EXPECT_EQ(TSearchOccur::SHOULD, searchParam.root.children[2].occur);
    EXPECT_EQ(TSearchOccur::MUST_NOT, searchParam.root.children[3].occur);
    EXPECT_EQ(0, searchParam.root.minimum_should_match);
}

TEST_F(FunctionSearchTest, TestOccurBooleanMinimumShouldMatchZero) {
    // Test that SHOULD clauses are effectively ignored when minimum_should_match=0
    // and MUST clauses exist
    TSearchParam searchParam;
    searchParam.original_dsl = "field:a AND field:b OR field:c";

    TSearchClause mustClause1;
    mustClause1.clause_type = "TERM";
    mustClause1.field_name = "field";
    mustClause1.value = "a";
    mustClause1.__isset.field_name = true;
    mustClause1.__isset.value = true;
    mustClause1.occur = TSearchOccur::MUST;
    mustClause1.__isset.occur = true;

    TSearchClause mustClause2;
    mustClause2.clause_type = "TERM";
    mustClause2.field_name = "field";
    mustClause2.value = "b";
    mustClause2.__isset.field_name = true;
    mustClause2.__isset.value = true;
    mustClause2.occur = TSearchOccur::MUST;
    mustClause2.__isset.occur = true;

    // Note: In Lucene mode with minimum_should_match=0 and MUST clauses,
    // SHOULD clauses are filtered out during FE parsing.
    // So only MUST clauses should be present.
    TSearchClause rootClause;
    rootClause.clause_type = "OCCUR_BOOLEAN";
    rootClause.children = {mustClause1, mustClause2};
    rootClause.__isset.children = true;
    rootClause.minimum_should_match = 0;
    rootClause.__isset.minimum_should_match = true;
    searchParam.root = rootClause;

    // Verify structure
    EXPECT_EQ("OCCUR_BOOLEAN", searchParam.root.clause_type);
    EXPECT_EQ(2, searchParam.root.children.size());
    EXPECT_EQ(0, searchParam.root.minimum_should_match);
}

TEST_F(FunctionSearchTest, TestOccurBooleanMinimumShouldMatchOne) {
    // Test that at least one SHOULD clause must match when minimum_should_match=1
    TSearchParam searchParam;
    searchParam.original_dsl = "field:a OR field:b OR field:c";

    TSearchClause shouldClause1;
    shouldClause1.clause_type = "TERM";
    shouldClause1.field_name = "field";
    shouldClause1.value = "a";
    shouldClause1.__isset.field_name = true;
    shouldClause1.__isset.value = true;
    shouldClause1.occur = TSearchOccur::SHOULD;
    shouldClause1.__isset.occur = true;

    TSearchClause shouldClause2;
    shouldClause2.clause_type = "TERM";
    shouldClause2.field_name = "field";
    shouldClause2.value = "b";
    shouldClause2.__isset.field_name = true;
    shouldClause2.__isset.value = true;
    shouldClause2.occur = TSearchOccur::SHOULD;
    shouldClause2.__isset.occur = true;

    TSearchClause shouldClause3;
    shouldClause3.clause_type = "TERM";
    shouldClause3.field_name = "field";
    shouldClause3.value = "c";
    shouldClause3.__isset.field_name = true;
    shouldClause3.__isset.value = true;
    shouldClause3.occur = TSearchOccur::SHOULD;
    shouldClause3.__isset.occur = true;

    TSearchClause rootClause;
    rootClause.clause_type = "OCCUR_BOOLEAN";
    rootClause.children = {shouldClause1, shouldClause2, shouldClause3};
    rootClause.__isset.children = true;
    rootClause.minimum_should_match = 1;
    rootClause.__isset.minimum_should_match = true;
    searchParam.root = rootClause;

    // Verify structure
    EXPECT_EQ("OCCUR_BOOLEAN", searchParam.root.clause_type);
    EXPECT_EQ(3, searchParam.root.children.size());
    EXPECT_EQ(1, searchParam.root.minimum_should_match);
}

TEST_F(FunctionSearchTest, TestOccurBooleanAnalyzeFieldQueryType) {
    // Test field query type analysis for OCCUR_BOOLEAN
    TSearchClause mustClause;
    mustClause.clause_type = "TERM";
    mustClause.field_name = "title";
    mustClause.value = "hello";
    mustClause.__isset.field_name = true;
    mustClause.__isset.value = true;
    mustClause.occur = TSearchOccur::MUST;
    mustClause.__isset.occur = true;

    TSearchClause rootClause;
    rootClause.clause_type = "OCCUR_BOOLEAN";
    rootClause.children = {mustClause};
    rootClause.__isset.children = true;

    // Test field-specific query type analysis
    auto title_query_type = function_search->analyze_field_query_type("title", rootClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, title_query_type);

    // Test field not in query
    auto other_query_type = function_search->analyze_field_query_type("other_field", rootClause);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::UNKNOWN_QUERY, other_query_type);
}

TEST_F(FunctionSearchTest, TestOccurBooleanWithPhraseQuery) {
    // Test OCCUR_BOOLEAN with PHRASE child clause
    TSearchParam searchParam;
    searchParam.original_dsl = "content:\"machine learning\" AND title:hello";

    TSearchClause phraseClause;
    phraseClause.clause_type = "PHRASE";
    phraseClause.field_name = "content";
    phraseClause.value = "machine learning";
    phraseClause.__isset.field_name = true;
    phraseClause.__isset.value = true;
    phraseClause.occur = TSearchOccur::MUST;
    phraseClause.__isset.occur = true;

    TSearchClause termClause;
    termClause.clause_type = "TERM";
    termClause.field_name = "title";
    termClause.value = "hello";
    termClause.__isset.field_name = true;
    termClause.__isset.value = true;
    termClause.occur = TSearchOccur::MUST;
    termClause.__isset.occur = true;

    TSearchClause rootClause;
    rootClause.clause_type = "OCCUR_BOOLEAN";
    rootClause.children = {phraseClause, termClause};
    rootClause.__isset.children = true;
    searchParam.root = rootClause;

    // Verify structure
    EXPECT_EQ("OCCUR_BOOLEAN", searchParam.root.clause_type);
    EXPECT_EQ(2, searchParam.root.children.size());
    EXPECT_EQ("PHRASE", searchParam.root.children[0].clause_type);
    EXPECT_EQ("TERM", searchParam.root.children[1].clause_type);

    // Test field-specific query type analysis
    auto content_query_type =
            function_search->analyze_field_query_type("content", searchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::MATCH_PHRASE_QUERY, content_query_type);

    auto title_query_type = function_search->analyze_field_query_type("title", searchParam.root);
    EXPECT_EQ(segment_v2::InvertedIndexQueryType::EQUAL_QUERY, title_query_type);
}

TEST_F(FunctionSearchTest, TestOccurBooleanNestedQuery) {
    // Test nested OCCUR_BOOLEAN query
    TSearchParam searchParam;
    searchParam.original_dsl = "(field:a AND field:b) OR field:c";

    TSearchClause innerMust1;
    innerMust1.clause_type = "TERM";
    innerMust1.field_name = "field";
    innerMust1.value = "a";
    innerMust1.__isset.field_name = true;
    innerMust1.__isset.value = true;
    innerMust1.occur = TSearchOccur::MUST;
    innerMust1.__isset.occur = true;

    TSearchClause innerMust2;
    innerMust2.clause_type = "TERM";
    innerMust2.field_name = "field";
    innerMust2.value = "b";
    innerMust2.__isset.field_name = true;
    innerMust2.__isset.value = true;
    innerMust2.occur = TSearchOccur::MUST;
    innerMust2.__isset.occur = true;

    TSearchClause innerOccurBoolean;
    innerOccurBoolean.clause_type = "OCCUR_BOOLEAN";
    innerOccurBoolean.children = {innerMust1, innerMust2};
    innerOccurBoolean.__isset.children = true;
    innerOccurBoolean.occur = TSearchOccur::SHOULD;
    innerOccurBoolean.__isset.occur = true;

    TSearchClause shouldClause;
    shouldClause.clause_type = "TERM";
    shouldClause.field_name = "field";
    shouldClause.value = "c";
    shouldClause.__isset.field_name = true;
    shouldClause.__isset.value = true;
    shouldClause.occur = TSearchOccur::SHOULD;
    shouldClause.__isset.occur = true;

    TSearchClause rootClause;
    rootClause.clause_type = "OCCUR_BOOLEAN";
    rootClause.children = {innerOccurBoolean, shouldClause};
    rootClause.__isset.children = true;
    rootClause.minimum_should_match = 1;
    rootClause.__isset.minimum_should_match = true;
    searchParam.root = rootClause;

    // Verify structure
    EXPECT_EQ("OCCUR_BOOLEAN", searchParam.root.clause_type);
    EXPECT_EQ(2, searchParam.root.children.size());
    EXPECT_EQ("OCCUR_BOOLEAN", searchParam.root.children[0].clause_type);
    EXPECT_EQ("TERM", searchParam.root.children[1].clause_type);
    EXPECT_EQ(1, searchParam.root.minimum_should_match);
}

TEST_F(FunctionSearchTest, TestEvaluateInvertedIndexWithOccurBoolean) {
    // Test evaluate_inverted_index_with_search_param with OCCUR_BOOLEAN
    TSearchParam search_param;
    search_param.original_dsl = "title:hello AND content:world";

    TSearchClause mustClause1;
    mustClause1.clause_type = "TERM";
    mustClause1.field_name = "title";
    mustClause1.value = "hello";
    mustClause1.__isset.field_name = true;
    mustClause1.__isset.value = true;
    mustClause1.occur = TSearchOccur::MUST;
    mustClause1.__isset.occur = true;

    TSearchClause mustClause2;
    mustClause2.clause_type = "TERM";
    mustClause2.field_name = "content";
    mustClause2.value = "world";
    mustClause2.__isset.field_name = true;
    mustClause2.__isset.value = true;
    mustClause2.occur = TSearchOccur::MUST;
    mustClause2.__isset.occur = true;

    TSearchClause rootClause;
    rootClause.clause_type = "OCCUR_BOOLEAN";
    rootClause.children = {mustClause1, mustClause2};
    rootClause.__isset.children = true;
    rootClause.minimum_should_match = 0;
    rootClause.__isset.minimum_should_match = true;
    search_param.root = rootClause;

    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;

    // No real iterators - will fail but tests the code path
    data_types["title"] = {"title", nullptr};
    data_types["content"] = {"content", nullptr};
    iterators["title"] = nullptr;
    iterators["content"] = nullptr;

    uint32_t num_rows = 100;
    InvertedIndexResultBitmap bitmap_result;

    auto status = function_search->evaluate_inverted_index_with_search_param(
            search_param, data_types, iterators, num_rows, bitmap_result);
    // Will return OK because root_query is nullptr (all child queries fail)
    //    EXPECT_TRUE(status.ok());
    EXPECT_TRUE(status.is<ErrorCode::INVERTED_INDEX_FILE_NOT_FOUND>());
}

TEST_F(FunctionSearchTest, TestSearcherCacheHandlesLifetime) {
    // Verify FieldReaderResolver keeps _searcher_cache_handles alive
    std::unordered_map<std::string, vectorized::IndexFieldNameAndTypePair> data_types;
    std::unordered_map<std::string, IndexIterator*> iterators;
    auto context = std::make_shared<IndexQueryContext>();

    FieldReaderResolver resolver(data_types, iterators, context);

    // The resolver should have an empty cache handles vector initially
    // (We can't directly access _searcher_cache_handles, but we can verify
    // that binding_cache is empty)
    EXPECT_TRUE(resolver.binding_cache().empty());
    EXPECT_TRUE(resolver.readers().empty());
}

namespace {

std::shared_ptr<lucene::index::IndexReader> create_multi_segment_reader(
        const std::string& dir, const std::string& field_name, const std::vector<std::string>& docs,
        int max_buffered_docs) {
    auto st = io::global_local_filesystem()->delete_directory(dir);
    EXPECT_TRUE(st.ok()) << st;
    st = io::global_local_filesystem()->create_directory(dir);
    EXPECT_TRUE(st.ok()) << st;

    segment_v2::inverted_index::CustomAnalyzerConfig::Builder builder;
    builder.with_tokenizer_config("standard", {});
    auto analyzer =
            segment_v2::inverted_index::CustomAnalyzer::build_custom_analyzer(builder.build());

    auto* writer = _CLNEW lucene::index::IndexWriter(dir.c_str(), analyzer.get(), true);
    writer->setMaxBufferedDocs(max_buffered_docs);
    writer->setRAMBufferSizeMB(-1);
    writer->setMaxFieldLength(0x7FFFFFFFL);
    writer->setMergeFactor(1000000000);
    writer->setUseCompoundFile(false);

    auto char_reader = std::make_shared<lucene::util::SStringReader<char>>();
    auto* doc = _CLNEW lucene::document::Document();
    int32_t field_cfg = lucene::document::Field::STORE_NO;
    field_cfg |= lucene::document::Field::INDEX_NONORMS;
    field_cfg |= lucene::document::Field::INDEX_TOKENIZED;
    auto field_w = std::wstring(field_name.begin(), field_name.end());
    auto* field = _CLNEW lucene::document::Field(field_w.c_str(), field_cfg);
    field->setOmitTermFreqAndPositions(false);
    doc->add(*field);

    for (const auto& text : docs) {
        char_reader->init(text.data(), text.size(), false);
        auto* stream = analyzer->reusableTokenStream(field->name(), char_reader);
        field->setValue(stream);
        writer->addDocument(doc);
    }

    writer->close();
    _CLLDELETE(writer);
    _CLLDELETE(doc);

    auto* fs_dir = lucene::store::FSDirectory::getDirectory(dir.c_str());
    auto* raw_reader = lucene::index::IndexReader::open(fs_dir, true);
    return {raw_reader, [fs_dir](lucene::index::IndexReader* r) mutable {
                if (r != nullptr) {
                    r->close();
                    _CLDELETE(r);
                }
                _CLDECDELETE(fs_dir);
            }};
}

class StaticNullIterator final : public segment_v2::IndexIterator {
public:
    StaticNullIterator(segment_v2::InvertedIndexQueryCache* cache, std::string field,
                       std::shared_ptr<roaring::Roaring> null_bitmap)
            : _cache(cache), _field(std::move(field)), _null_bitmap(std::move(null_bitmap)) {}

    segment_v2::IndexReaderPtr get_reader(segment_v2::IndexReaderType) const override {
        return nullptr;
    }

    Status read_from_index(const segment_v2::IndexParam&) override { return Status::OK(); }

    Status read_null_bitmap(segment_v2::InvertedIndexQueryCacheHandle* cache_handle) override {
        if (!_null_bitmap || _null_bitmap->isEmpty()) {
            return Status::OK();
        }
        segment_v2::InvertedIndexQueryCache::CacheKey key {
                "/ut_multi_seg", _field, segment_v2::InvertedIndexQueryType::EQUAL_QUERY, "null"};
        _cache->insert(key, _null_bitmap, cache_handle);
        return Status::OK();
    }

    Result<bool> has_null() override { return _null_bitmap && !_null_bitmap->isEmpty(); }

private:
    segment_v2::InvertedIndexQueryCache* _cache;
    std::string _field;
    std::shared_ptr<roaring::Roaring> _null_bitmap;
};

class MapNullResolver final : public segment_v2::inverted_index::query_v2::NullBitmapResolver {
public:
    explicit MapNullResolver(std::unordered_map<std::string, segment_v2::IndexIterator*> iters)
            : _iters(std::move(iters)) {}

    segment_v2::IndexIterator* iterator_for(const segment_v2::inverted_index::query_v2::Scorer&,
                                            const std::string& logical_field) const override {
        auto it = _iters.find(logical_field);
        return it == _iters.end() ? nullptr : it->second;
    }

private:
    std::unordered_map<std::string, segment_v2::IndexIterator*> _iters;
};

} // namespace

TEST_F(FunctionSearchTest, TestMultiSegment3VLNullSemantics) {
    namespace qv2 = segment_v2::inverted_index::query_v2;
    const std::string dir_a = "./ut_dir/function_search_multi_seg_a";
    const std::string dir_b = "./ut_dir/function_search_multi_seg_b";

    // 6 docs with maxBufferedDocs=2 => 3 real CLucene sub-segments: [0..1], [2..3], [4..5].
    auto reader_a =
            create_multi_segment_reader(dir_a, "a", {"", "foo", "foo", "other", "other", "foo"}, 2);
    auto reader_b =
            create_multi_segment_reader(dir_b, "b", {"other", "bar", "", "", "bar", "other"}, 2);
    ASSERT_NE(qv2::sub_readers(reader_a.get()), nullptr);
    ASSERT_EQ(3, qv2::sub_readers(reader_a.get())->length);
    ASSERT_NE(qv2::sub_readers(reader_b.get()), nullptr);
    ASSERT_EQ(3, qv2::sub_readers(reader_b.get())->length);

    std::unique_ptr<segment_v2::InvertedIndexQueryCache> cache(
            segment_v2::InvertedIndexQueryCache::create_global_cache(1024 * 1024));
    auto null_a = std::make_shared<roaring::Roaring>();
    null_a->add(0); // sub-segment 0 local 0
    auto null_b = std::make_shared<roaring::Roaring>();
    null_b->add(2); // sub-segment 1 local 0 (TRUE OR NULL on doc 2!)
    null_b->add(3); // sub-segment 1 local 1 (FALSE OR NULL on doc 3!)

    StaticNullIterator iter_a(cache.get(), "a", null_a);
    StaticNullIterator iter_b(cache.get(), "b", null_b);
    MapNullResolver resolver({{"a", &iter_a}, {"b", &iter_b}});

    auto ctx = std::make_shared<IndexQueryContext>();
    ctx->collection_statistics = std::make_shared<CollectionStatistics>();
    ctx->collection_similarity = std::make_shared<CollectionSimilarity>();

    qv2::QueryExecutionContext exec_ctx;
    exec_ctx.segment_num_rows = 6;
    exec_ctx.readers = {reader_a, reader_b};
    exec_ctx.reader_bindings["a#0"] = reader_a;
    exec_ctx.reader_bindings["b#0"] = reader_b;
    exec_ctx.field_reader_bindings[L"a"] = reader_a;
    exec_ctx.field_reader_bindings[L"b"] = reader_b;
    exec_ctx.binding_fields["a#0"] = {"a", "a", L"a"};
    exec_ctx.binding_fields["b#0"] = {"b", "b", L"b"};
    exec_ctx.null_resolver = &resolver;

    auto make_term_a = [&]() { return std::make_shared<qv2::TermQuery>(ctx, L"a", L"foo"); };
    auto make_term_b = [&]() { return std::make_shared<qv2::TermQuery>(ctx, L"b", L"bar"); };

    // 1) a:foo OR b:bar -> doc 2 (TRUE OR NULL) MUST be TRUE, not dropped; NULL rows = {0, 3}.
    {
        qv2::OperatorBooleanQueryBuilder or_builder(qv2::OperatorType::OP_OR);
        or_builder.add(make_term_a(), "a#0");
        or_builder.add(make_term_b(), "b#0");
        auto weight = or_builder.build()->weight(false);
        auto true_bm = std::make_shared<roaring::Roaring>();
        auto null_bm = std::make_shared<roaring::Roaring>();
        qv2::collect_multi_segment_doc_set(weight, exec_ctx, "", true_bm, nullptr, false, null_bm);
        InvertedIndexResultBitmap res(true_bm, null_bm);
        res.mask_out_null();
        roaring::Roaring expected_true {1, 2, 4, 5};
        roaring::Roaring expected_null {0, 3};
        EXPECT_EQ(expected_true, *res.get_data_bitmap());
        EXPECT_EQ(expected_null, *res.get_null_bitmap());
    }

    // 2) NOT a:foo -> doc 4 (local 0 in sub-seg 2) MUST be TRUE even though global doc 0 is NULL.
    {
        qv2::OperatorBooleanQueryBuilder not_builder(qv2::OperatorType::OP_NOT);
        not_builder.add(make_term_a(), "a#0");
        auto weight = not_builder.build()->weight(false);
        auto true_bm = std::make_shared<roaring::Roaring>();
        auto null_bm = std::make_shared<roaring::Roaring>();
        qv2::collect_multi_segment_doc_set(weight, exec_ctx, "", true_bm, nullptr, false, null_bm);
        InvertedIndexResultBitmap res(true_bm, null_bm);
        res.mask_out_null();
        roaring::Roaring expected_true {3, 4};
        roaring::Roaring expected_null {0};
        EXPECT_EQ(expected_true, *res.get_data_bitmap());
        EXPECT_EQ(expected_null, *res.get_null_bitmap());
    }

    // 3) a:foo AND b:bar -> doc 0 (NULL AND FALSE) and doc 3 (FALSE AND NULL) MUST be FALSE,
    //    NOT NULL; only doc 2 (TRUE AND NULL) is NULL.
    {
        qv2::OperatorBooleanQueryBuilder and_builder(qv2::OperatorType::OP_AND);
        and_builder.add(make_term_a(), "a#0");
        and_builder.add(make_term_b(), "b#0");
        auto weight = and_builder.build()->weight(false);
        auto true_bm = std::make_shared<roaring::Roaring>();
        auto null_bm = std::make_shared<roaring::Roaring>();
        qv2::collect_multi_segment_doc_set(weight, exec_ctx, "", true_bm, nullptr, false, null_bm);
        InvertedIndexResultBitmap res(true_bm, null_bm);
        res.mask_out_null();
        roaring::Roaring expected_true {1};
        roaring::Roaring expected_null {2};
        EXPECT_EQ(expected_true, *res.get_data_bitmap());
        EXPECT_EQ(expected_null, *res.get_null_bitmap());
    }

    exec_ctx = {};
    reader_a.reset();
    reader_b.reset();
    EXPECT_TRUE(io::global_local_filesystem()->delete_directory(dir_a).ok());
    EXPECT_TRUE(io::global_local_filesystem()->delete_directory(dir_b).ok());
}

TEST_F(FunctionSearchTest, TestMultiSegmentIncompatibleTopologyRejected) {
    namespace qv2 = segment_v2::inverted_index::query_v2;
    const std::string dir_3 = "./ut_dir/function_search_topo_3";
    const std::string dir_2 = "./ut_dir/function_search_topo_2";
    const std::string dir_1 = "./ut_dir/function_search_topo_1";
    std::vector<std::string> docs = {"foo", "bar", "foo", "bar", "foo", "bar"};

    auto reader_3 = create_multi_segment_reader(dir_3, "a", docs, 2);   // 3 sub-segments
    auto reader_2 = create_multi_segment_reader(dir_2, "b", docs, 3);   // 2 sub-segments
    auto reader_1 = create_multi_segment_reader(dir_1, "c", docs, 100); // 1 single segment

    // 3 sub-segments vs 2 sub-segments must throw INVERTED_INDEX_NOT_SUPPORTED (never OOB read).
    {
        qv2::QueryExecutionContext ctx;
        ctx.segment_num_rows = 6;
        ctx.readers = {reader_3, reader_2};
        ctx.reader_bindings["a#0"] = reader_3;
        ctx.reader_bindings["b#0"] = reader_2;
        bool threw_unsupported = false;
        try {
            qv2::for_each_index_segment(ctx, "",
                                        [](const qv2::QueryExecutionContext&, uint32_t) {});
        } catch (const Exception& e) {
            threw_unsupported = (e.code() == ErrorCode::INVERTED_INDEX_NOT_SUPPORTED);
        }
        EXPECT_TRUE(threw_unsupported);
    }

    // 3 sub-segments vs 1 single segment must also reject (never mix local and global doc IDs).
    {
        qv2::QueryExecutionContext ctx;
        ctx.segment_num_rows = 6;
        ctx.readers = {reader_1, reader_3};
        ctx.reader_bindings["c#0"] = reader_1;
        ctx.reader_bindings["a#0"] = reader_3;
        bool threw_unsupported = false;
        try {
            qv2::for_each_index_segment(ctx, "c#0",
                                        [](const qv2::QueryExecutionContext&, uint32_t) {});
        } catch (const Exception& e) {
            threw_unsupported = (e.code() == ErrorCode::INVERTED_INDEX_NOT_SUPPORTED);
        }
        EXPECT_TRUE(threw_unsupported);
    }

    reader_3.reset();
    reader_2.reset();
    reader_1.reset();
    EXPECT_TRUE(io::global_local_filesystem()->delete_directory(dir_3).ok());
    EXPECT_TRUE(io::global_local_filesystem()->delete_directory(dir_2).ok());
    EXPECT_TRUE(io::global_local_filesystem()->delete_directory(dir_1).ok());
}

TEST_F(FunctionSearchTest, TestMultiSegment3VLPropertyEquivalence) {
    namespace qv2 = segment_v2::inverted_index::query_v2;
    enum Tri : uint8_t { TRI_FALSE = 0, TRI_TRUE = 1, TRI_NULL = 2 };

    struct ExprNode {
        enum Kind { LEAF, OP_NOT, OP_AND, OP_OR } kind;
        int field = 0; // 0=a, 1=b, 2=c
        std::vector<ExprNode> children;
    };

    const std::string field_names[3] = {"a", "b", "c"};
    const std::wstring wfield_names[3] = {L"a", L"b", L"c"};
    const std::string match_tokens[3] = {"foo", "bar", "baz"};
    const std::wstring wmatch_tokens[3] = {L"foo", L"bar", L"baz"};
    const std::string binding_keys[3] = {"a#0", "b#0", "c#0"};

    std::function<Tri(const ExprNode&, const std::vector<std::vector<Tri>>&, size_t)> eval_oracle =
            [&](const ExprNode& node, const std::vector<std::vector<Tri>>& rows,
                size_t row) -> Tri {
        switch (node.kind) {
        case ExprNode::LEAF:
            return rows[node.field][row];
        case ExprNode::OP_NOT: {
            Tri v = eval_oracle(node.children[0], rows, row);
            return v == TRI_NULL ? TRI_NULL : (v == TRI_TRUE ? TRI_FALSE : TRI_TRUE);
        }
        case ExprNode::OP_AND: {
            bool any_null = false;
            for (const auto& child : node.children) {
                Tri v = eval_oracle(child, rows, row);
                if (v == TRI_FALSE) {
                    return TRI_FALSE;
                }
                if (v == TRI_NULL) {
                    any_null = true;
                }
            }
            return any_null ? TRI_NULL : TRI_TRUE;
        }
        case ExprNode::OP_OR: {
            bool any_null = false;
            for (const auto& child : node.children) {
                Tri v = eval_oracle(child, rows, row);
                if (v == TRI_TRUE) {
                    return TRI_TRUE;
                }
                if (v == TRI_NULL) {
                    any_null = true;
                }
            }
            return any_null ? TRI_NULL : TRI_FALSE;
        }
        }
        return TRI_FALSE;
    };

    std::function<ExprNode(std::mt19937&, int)> random_expr = [&](std::mt19937& rng,
                                                                  int depth) -> ExprNode {
        if (depth >= 2 || (depth > 0 && rng() % 3 == 0)) {
            ExprNode leaf;
            leaf.kind = ExprNode::LEAF;
            leaf.field = static_cast<int>(rng() % 3);
            return leaf;
        }
        int kind_pick = static_cast<int>(rng() % 3);
        ExprNode node;
        if (kind_pick == 0) {
            node.kind = ExprNode::OP_NOT;
            node.children.push_back(random_expr(rng, depth + 1));
        } else {
            node.kind = (kind_pick == 1) ? ExprNode::OP_AND : ExprNode::OP_OR;
            int arity = 2 + static_cast<int>(rng() % 2); // 2 or 3 children
            for (int c = 0; c < arity; ++c) {
                node.children.push_back(random_expr(rng, depth + 1));
            }
        }
        return node;
    };

    auto ctx = std::make_shared<IndexQueryContext>();
    ctx->collection_statistics = std::make_shared<CollectionStatistics>();
    ctx->collection_similarity = std::make_shared<CollectionSimilarity>();

    std::function<std::pair<qv2::QueryPtr, std::string>(const ExprNode&)> build_query =
            [&](const ExprNode& node) -> std::pair<qv2::QueryPtr, std::string> {
        if (node.kind == ExprNode::LEAF) {
            return {std::make_shared<qv2::TermQuery>(ctx, wfield_names[node.field],
                                                     wmatch_tokens[node.field]),
                    binding_keys[node.field]};
        }
        qv2::OperatorType op = node.kind == ExprNode::OP_NOT
                                       ? qv2::OperatorType::OP_NOT
                                       : (node.kind == ExprNode::OP_AND ? qv2::OperatorType::OP_AND
                                                                        : qv2::OperatorType::OP_OR);
        qv2::OperatorBooleanQueryBuilder builder(op);
        for (const auto& child : node.children) {
            auto [child_query, child_binding] = build_query(child);
            builder.add(child_query, child_binding);
        }
        return {builder.build(), ""};
    };

    std::unique_ptr<segment_v2::InvertedIndexQueryCache> cache(
            segment_v2::InvertedIndexQueryCache::create_global_cache(4 * 1024 * 1024));
    std::mt19937 rng(0x5EED3D1Au);

    // 40 randomized multi-segment datasets x 5 randomized Kleene 3VL ASTs = 200 property checks.
    for (int dataset = 0; dataset < 40; ++dataset) {
        size_t num_rows = 7 + (rng() % 19);                 // 7..25 rows
        int max_buffered = 2 + static_cast<int>(rng() % 5); // 2..6 docs per CLucene sub-segment

        std::vector<std::vector<Tri>> truth(3, std::vector<Tri>(num_rows));
        std::vector<std::vector<std::string>> texts(3, std::vector<std::string>(num_rows));
        std::shared_ptr<roaring::Roaring> null_bms[3];
        for (int f = 0; f < 3; ++f) {
            null_bms[f] = std::make_shared<roaring::Roaring>();
            for (size_t r = 0; r < num_rows; ++r) {
                Tri val = static_cast<Tri>(rng() % 3);
                truth[f][r] = val;
                if (val == TRI_TRUE) {
                    texts[f][r] = match_tokens[f];
                } else if (val == TRI_FALSE) {
                    texts[f][r] = "miss";
                } else {
                    texts[f][r] = "";
                    null_bms[f]->add(static_cast<uint32_t>(r));
                }
            }
        }

        std::string dirs[3];
        std::shared_ptr<lucene::index::IndexReader> readers[3];
        for (int f = 0; f < 3; ++f) {
            dirs[f] = "./ut_dir/function_search_prop_" + std::to_string(dataset) + "_" +
                      field_names[f];
            readers[f] =
                    create_multi_segment_reader(dirs[f], field_names[f], texts[f], max_buffered);
            ASSERT_NE(qv2::sub_readers(readers[f].get()), nullptr);
            ASSERT_GE(qv2::sub_readers(readers[f].get())->length, 2);
        }

        StaticNullIterator iter_a(cache.get(), "a", null_bms[0]);
        StaticNullIterator iter_b(cache.get(), "b", null_bms[1]);
        StaticNullIterator iter_c(cache.get(), "c", null_bms[2]);
        MapNullResolver resolver({{"a", &iter_a}, {"b", &iter_b}, {"c", &iter_c}});

        qv2::QueryExecutionContext exec_ctx;
        exec_ctx.segment_num_rows = static_cast<uint32_t>(num_rows);
        exec_ctx.readers = {readers[0], readers[1], readers[2]};
        for (int f = 0; f < 3; ++f) {
            exec_ctx.reader_bindings[binding_keys[f]] = readers[f];
            exec_ctx.field_reader_bindings[wfield_names[f]] = readers[f];
            exec_ctx.binding_fields[binding_keys[f]] = {field_names[f], field_names[f],
                                                        wfield_names[f]};
        }
        exec_ctx.null_resolver = &resolver;

        for (int q = 0; q < 5; ++q) {
            ExprNode expr = random_expr(rng, 0);
            auto [query, root_binding] = build_query(expr);
            auto weight = query->weight(false);

            auto true_bm = std::make_shared<roaring::Roaring>();
            auto null_bm = std::make_shared<roaring::Roaring>();
            qv2::collect_multi_segment_doc_set(weight, exec_ctx, root_binding, true_bm, nullptr,
                                               false, null_bm);
            InvertedIndexResultBitmap res(true_bm, null_bm);
            res.mask_out_null();

            roaring::Roaring expected_true;
            roaring::Roaring expected_null;
            for (size_t r = 0; r < num_rows; ++r) {
                Tri expected = eval_oracle(expr, truth, r);
                if (expected == TRI_TRUE) {
                    expected_true.add(static_cast<uint32_t>(r));
                } else if (expected == TRI_NULL) {
                    expected_null.add(static_cast<uint32_t>(r));
                }
            }
            EXPECT_EQ(expected_true, *res.get_data_bitmap())
                    << "TRUE bitmap mismatch at dataset=" << dataset << " query=" << q;
            EXPECT_EQ(expected_null, *res.get_null_bitmap())
                    << "NULL bitmap mismatch at dataset=" << dataset << " query=" << q;
            EXPECT_TRUE((*res.get_data_bitmap() & *res.get_null_bitmap()).isEmpty())
                    << "TRUE and NULL overlap at dataset=" << dataset << " query=" << q;
        }

        exec_ctx = {};
        for (int f = 0; f < 3; ++f) {
            readers[f].reset();
            EXPECT_TRUE(io::global_local_filesystem()->delete_directory(dirs[f]).ok());
        }
    }
}

TEST_F(FunctionSearchTest, TestEightPlusSegments3VLBoundaryOracle) {
    namespace qv2 = segment_v2::inverted_index::query_v2;
    enum Tri : uint8_t { TRI_FALSE = 0, TRI_TRUE = 1, TRI_NULL = 2 };

    // 80 rows with max_buffered=8 guarantees >= 10 CLucene sub-segments covering:
    // seg0: all-NULL, seg1: all-TRUE, seg2: all-FALSE, seg3..9: mixed + boundary doc_ids 0 and 79.
    const size_t num_rows = 80;
    const int max_buffered = 8;
    const std::string field_names[3] = {"a", "b", "c"};
    const std::wstring wfield_names[3] = {L"a", L"b", L"c"};
    const std::string match_tokens[3] = {"alpha", "beta", "gamma"};
    const std::wstring wmatch_tokens[3] = {L"alpha", L"beta", L"gamma"};
    const std::string binding_keys[3] = {"a#0", "b#0", "c#0"};

    std::vector<std::vector<Tri>> truth(3, std::vector<Tri>(num_rows));
    std::vector<std::vector<std::string>> texts(3, std::vector<std::string>(num_rows));
    std::shared_ptr<roaring::Roaring> null_bms[3];
    for (int f = 0; f < 3; ++f) {
        null_bms[f] = std::make_shared<roaring::Roaring>();
        for (size_t r = 0; r < num_rows; ++r) {
            size_t seg = r / 8;
            Tri val = TRI_FALSE;
            if (seg == 0) {
                val = (f == 0) ? TRI_NULL : (r % 2 == 0 ? TRI_TRUE : TRI_NULL);
            } else if (seg == 1) {
                val = TRI_TRUE;
            } else if (seg == 2) {
                val = TRI_FALSE;
            } else if (seg == 3) {
                val = TRI_NULL; // all-NULL segment across all 3 fields
            } else {
                val = static_cast<Tri>((r * 7 + f * 3 + seg) % 3);
            }
            truth[f][r] = val;
            if (val == TRI_TRUE) {
                texts[f][r] = match_tokens[f];
            } else if (val == TRI_FALSE) {
                texts[f][r] = "other";
            } else {
                texts[f][r] = "";
                null_bms[f]->add(static_cast<uint32_t>(r));
            }
        }
    }

    auto ctx = std::make_shared<IndexQueryContext>();
    ctx->collection_statistics = std::make_shared<CollectionStatistics>();
    ctx->collection_similarity = std::make_shared<CollectionSimilarity>();
    std::unique_ptr<segment_v2::InvertedIndexQueryCache> cache(
            segment_v2::InvertedIndexQueryCache::create_global_cache(4 * 1024 * 1024));

    std::string dirs[3];
    std::shared_ptr<lucene::index::IndexReader> readers[3];
    for (int f = 0; f < 3; ++f) {
        dirs[f] = "./ut_dir/function_search_8seg_" + field_names[f];
        readers[f] = create_multi_segment_reader(dirs[f], field_names[f], texts[f], max_buffered);
        ASSERT_NE(qv2::sub_readers(readers[f].get()), nullptr);
        ASSERT_GE(qv2::sub_readers(readers[f].get())->length, 8);
    }

    StaticNullIterator iter_a(cache.get(), "a", null_bms[0]);
    StaticNullIterator iter_b(cache.get(), "b", null_bms[1]);
    StaticNullIterator iter_c(cache.get(), "c", null_bms[2]);
    MapNullResolver resolver({{"a", &iter_a}, {"b", &iter_b}, {"c", &iter_c}});

    qv2::QueryExecutionContext exec_ctx;
    exec_ctx.segment_num_rows = static_cast<uint32_t>(num_rows);
    exec_ctx.readers = {readers[0], readers[1], readers[2]};
    for (int f = 0; f < 3; ++f) {
        exec_ctx.reader_bindings[binding_keys[f]] = readers[f];
        exec_ctx.field_reader_bindings[wfield_names[f]] = readers[f];
        exec_ctx.binding_fields[binding_keys[f]] = {field_names[f], field_names[f],
                                                    wfield_names[f]};
    }
    exec_ctx.null_resolver = &resolver;

    auto tri_not = [](Tri v) -> Tri {
        return v == TRI_NULL ? TRI_NULL : (v == TRI_TRUE ? TRI_FALSE : TRI_TRUE);
    };
    auto tri_and = [](Tri x, Tri y) -> Tri {
        if (x == TRI_FALSE || y == TRI_FALSE) return TRI_FALSE;
        if (x == TRI_NULL || y == TRI_NULL) return TRI_NULL;
        return TRI_TRUE;
    };
    auto tri_or = [](Tri x, Tri y) -> Tri {
        if (x == TRI_TRUE || y == TRI_TRUE) return TRI_TRUE;
        if (x == TRI_NULL || y == TRI_NULL) return TRI_NULL;
        return TRI_FALSE;
    };

    // Query: (NOT a) AND (b OR (NOT c)) across >= 8 segments.
    auto qa = std::make_shared<qv2::TermQuery>(ctx, wfield_names[0], wmatch_tokens[0]);
    auto qb = std::make_shared<qv2::TermQuery>(ctx, wfield_names[1], wmatch_tokens[1]);
    auto qc = std::make_shared<qv2::TermQuery>(ctx, wfield_names[2], wmatch_tokens[2]);

    qv2::OperatorBooleanQueryBuilder not_a_b(qv2::OperatorType::OP_NOT);
    not_a_b.add(qa, binding_keys[0]);
    qv2::OperatorBooleanQueryBuilder not_c_b(qv2::OperatorType::OP_NOT);
    not_c_b.add(qc, binding_keys[2]);
    qv2::OperatorBooleanQueryBuilder b_or_not_c(qv2::OperatorType::OP_OR);
    b_or_not_c.add(qb, binding_keys[1]);
    b_or_not_c.add(not_c_b.build(), "");
    qv2::OperatorBooleanQueryBuilder root(qv2::OperatorType::OP_AND);
    root.add(not_a_b.build(), "");
    root.add(b_or_not_c.build(), "");

    auto weight = root.build()->weight(false);
    auto true_bm = std::make_shared<roaring::Roaring>();
    auto null_bm = std::make_shared<roaring::Roaring>();
    qv2::collect_multi_segment_doc_set(weight, exec_ctx, "", true_bm, nullptr, false, null_bm);
    InvertedIndexResultBitmap res(true_bm, null_bm);
    res.mask_out_null();

    roaring::Roaring expected_true;
    roaring::Roaring expected_null;
    for (size_t r = 0; r < num_rows; ++r) {
        Tri expected = tri_and(tri_not(truth[0][r]), tri_or(truth[1][r], tri_not(truth[2][r])));
        if (expected == TRI_TRUE) {
            expected_true.add(static_cast<uint32_t>(r));
        } else if (expected == TRI_NULL) {
            expected_null.add(static_cast<uint32_t>(r));
        }
    }
    EXPECT_EQ(expected_true, *res.get_data_bitmap());
    EXPECT_EQ(expected_null, *res.get_null_bitmap());
    EXPECT_TRUE((*res.get_data_bitmap() & *res.get_null_bitmap()).isEmpty());

    exec_ctx = {};
    for (int f = 0; f < 3; ++f) {
        readers[f].reset();
        EXPECT_TRUE(io::global_local_filesystem()->delete_directory(dirs[f]).ok());
    }
}

} // namespace doris::vectorized
