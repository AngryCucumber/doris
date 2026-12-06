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

#include <gtest/gtest.h>
#include <rapidjson/document.h>

#include <memory>
#include <random>
#include <string>

#include "vec/columns/column_array.h"
#include "vec/columns/column_const.h"
#include "vec/columns/column_map.h"
#include "vec/columns/column_nullable.h"
#include "vec/columns/column_string.h"
#include "vec/columns/column_struct.h"
#include "vec/core/field.h"
#include "vec/data_types/data_type_array.h"
#include "vec/data_types/data_type_factory.hpp"
#include "vec/data_types/data_type_map.h"
#include "vec/data_types/data_type_nullable.h"
#include "vec/data_types/data_type_number.h"
#include "vec/data_types/data_type_string.h"
#include "vec/data_types/data_type_struct.h"

namespace doris::vectorized {

struct DataTypeTestCases {
    FieldVector field_values;
    std::vector<String> expect_values;
};

TEST(ToStringMethodTest, DataTypeToStringTest) {
    // prepare field
    DataTypeTestCases cases;
    DataTypes data_types;
    std::vector<PrimitiveType> type_ids = {PrimitiveType::TYPE_BIGINT, PrimitiveType::TYPE_STRING,
                                           PrimitiveType::TYPE_DECIMAL32};
    Array a1, a2;
    a1.push_back(Field::create_field<TYPE_BIGINT>(Int64(123)));
    a1.push_back(Field());
    a1.push_back(Field::create_field<TYPE_BIGINT>(Int64(12345678)));
    a1.push_back(Field::create_field<TYPE_BIGINT>(Int64(0)));
    a2.push_back(Field::create_field<TYPE_STRING>(String("hello amory")));
    a2.push_back(Field::create_field<TYPE_STRING>("NULL"));
    a2.push_back(Field::create_field<TYPE_STRING>(String("cute amory")));
    a2.push_back(Field());
    Map m;
    m.push_back(Field::create_field<TYPE_ARRAY>(a1));
    m.push_back(Field::create_field<TYPE_ARRAY>(a2));

    Tuple t;
    t.push_back(Field::create_field<TYPE_LARGEINT>(Int128(12345454342)));
    t.push_back(Field::create_field<TYPE_STRING>(String("amory cute")));
    t.push_back(Field::create_field<TYPE_BIGINT>(Int64(0)));

    cases.field_values = {Field::create_field<TYPE_BIGINT>(Int64(12)),
                          Field::create_field<TYPE_STRING>(String(" hello amory , cute amory ")),
                          Field::create_field<TYPE_DECIMAL32>(Decimal32(-12345678)),
                          Field::create_field<TYPE_ARRAY>(a1),
                          Field::create_field<TYPE_ARRAY>(a2),
                          Field::create_field<TYPE_STRUCT>(t),
                          Field::create_field<TYPE_MAP>(m)};
    cases.expect_values = {"12",
                           " hello amory , cute amory ",
                           "-12345678",
                           "[123, null, 12345678, 0]",
                           R"(["hello amory", "NULL", "cute amory", null])",
                           R"({"1":12345454342, "2":"amory cute", "3":0})",
                           R"({123:"hello amory", null:"NULL", 12345678:"cute amory", 0:null})"};

    for (const auto id : type_ids) {
        const auto data_type = DataTypeFactory::instance().create_data_type(
                id, false, BeConsts::MAX_DECIMAL32_PRECISION, 0);
        data_types.push_back(data_type);
    }

    // complex type
    DataTypePtr n1 = std::make_shared<DataTypeNullable>(std::make_shared<DataTypeInt32>());
    DataTypePtr n3 = std::make_shared<DataTypeNullable>(std::make_shared<DataTypeInt128>());
    DataTypePtr s1 = std::make_shared<DataTypeNullable>(std::make_shared<DataTypeString>());
    DataTypePtr u1 = std::make_shared<DataTypeNullable>(std::make_shared<DataTypeInt64>());

    DataTypePtr a = std::make_shared<DataTypeArray>(u1);
    data_types.push_back(a);
    DataTypePtr au = std::make_shared<DataTypeArray>(s1);
    data_types.push_back(au);
    DataTypes dataTypes;
    dataTypes.push_back(n3);
    dataTypes.push_back(s1);
    dataTypes.push_back(u1);

    // data_type_struct
    DataTypePtr s = std::make_shared<DataTypeStruct>(dataTypes);
    data_types.push_back(s);

    DataTypePtr mt = std::make_shared<DataTypeMap>(u1, s1);
    data_types.push_back(mt);

    for (int i = 0; i < data_types.size(); ++i) {
        DataTypePtr data_type = data_types[i];
        std::cout << i << " : " << data_type->get_name() << std::endl;
        const auto field = cases.field_values[i];
        ColumnPtr col = data_type->create_column_const(1, field);
        std::cout << "col name:" << col->get_name() << std::endl;
        std::string to = data_type->to_string(*col, 1);
        std::string expect = cases.expect_values[i];
        //        std::cout << "expect: " << expect << " to : " << to << std::endl;
        ASSERT_EQ(cases.expect_values[i], to);
    }
}

TEST(ToStringMethodTest, NestedStringRfc8259JsonEscapingTest) {
    auto str_type = std::make_shared<DataTypeString>();
    auto nullable_str = std::make_shared<DataTypeNullable>(str_type);
    auto arr_str_type = std::make_shared<DataTypeArray>(nullable_str);
    auto nested_arr_type =
            std::make_shared<DataTypeArray>(std::make_shared<DataTypeNullable>(arr_str_type));
    auto map_type = std::make_shared<DataTypeMap>(nullable_str, nullable_str);
    auto struct_type = std::make_shared<DataTypeStruct>(DataTypes {nullable_str}, Strings {"msg"});

    const std::string with_nul("x\0y\x01\x1f", 5);
    const std::string tricky = "quote\"slash\\nl\ncr\rtab\tbs\bff\f中文";

    auto serialize = [](const DataTypePtr& type, const Field& value, bool escape_nested) {
        auto col = type->create_column();
        col->insert(value);
        auto out = ColumnString::create();
        BufferWritable bw(*out);
        auto opts = DataTypeSerDe::get_default_format_options();
        opts.escape_nested_string_to_json = escape_nested;
        type->get_serde()->to_string(*col, 0, bw, opts);
        bw.commit();
        return out->get_data_at(0).to_string();
    };

    // Top-level STRING is never quoted or JSON-escaped even when the nested option is enabled.
    ASSERT_EQ(tricky, serialize(str_type, Field::create_field<TYPE_STRING>(tricky), false));
    ASSERT_EQ(tricky, serialize(str_type, Field::create_field<TYPE_STRING>(tricky), true));

    Array arr;
    arr.push_back(Field::create_field<TYPE_STRING>(tricky));
    arr.push_back(Field::create_field<TYPE_STRING>(with_nul));
    arr.push_back(Field::create_field<TYPE_STRING>(String("")));
    arr.push_back(Field());
    const Field arr_field = Field::create_field<TYPE_ARRAY>(arr);

    // Default behavior remains unchanged for backwards compatibility.
    const std::string unescaped_arr = serialize(arr_str_type, arr_field, false);
    ASSERT_EQ("[\"" + tricky + "\", \"" + with_nul + "\", \"\", null]", unescaped_arr);

    // Enabled: strict RFC 8259 JSON escaping that round-trips cleanly through rapidjson.
    const std::string escaped_arr = serialize(arr_str_type, arr_field, true);
    ASSERT_EQ(R"(["quote\"slash\\nl\ncr\rtab\tbs\bff\f中文", "x\u0000y\u0001\u001f", "", null])",
              escaped_arr);
    rapidjson::Document doc;
    doc.Parse(escaped_arr.data(), escaped_arr.size());
    ASSERT_FALSE(doc.HasParseError()) << escaped_arr;
    ASSERT_TRUE(doc.IsArray());
    ASSERT_EQ(4U, doc.Size());
    ASSERT_EQ(tricky, std::string(doc[0].GetString(), doc[0].GetStringLength()));
    ASSERT_EQ(with_nul, std::string(doc[1].GetString(), doc[1].GetStringLength()));
    ASSERT_EQ("", std::string(doc[2].GetString(), doc[2].GetStringLength()));
    ASSERT_TRUE(doc[3].IsNull());

    // Deeply nested ARRAY<ARRAY<STRING>>
    Array outer;
    outer.push_back(arr_field);
    outer.push_back(Field());
    const std::string escaped_nested =
            serialize(nested_arr_type, Field::create_field<TYPE_ARRAY>(outer), true);
    rapidjson::Document nested_doc;
    nested_doc.Parse(escaped_nested.data(), escaped_nested.size());
    ASSERT_FALSE(nested_doc.HasParseError()) << escaped_nested;
    ASSERT_TRUE(nested_doc.IsArray());
    ASSERT_EQ(2U, nested_doc.Size());
    ASSERT_EQ(tricky,
              std::string(nested_doc[0][0].GetString(), nested_doc[0][0].GetStringLength()));
    ASSERT_EQ(with_nul,
              std::string(nested_doc[0][1].GetString(), nested_doc[0][1].GetStringLength()));
    ASSERT_TRUE(nested_doc[1].IsNull());

    // MAP<STRING, STRING> and STRUCT<msg:STRING> also escape nested strings cleanly.
    Array map_keys;
    map_keys.push_back(Field::create_field<TYPE_STRING>(String("k\"1")));
    Array map_vals;
    map_vals.push_back(Field::create_field<TYPE_STRING>(String("v\\1\n2")));
    Map map_val;
    map_val.push_back(Field::create_field<TYPE_ARRAY>(map_keys));
    map_val.push_back(Field::create_field<TYPE_ARRAY>(map_vals));
    ASSERT_EQ(R"({"k\"1":"v\\1\n2"})",
              serialize(map_type, Field::create_field<TYPE_MAP>(map_val), true));

    Tuple struct_val;
    struct_val.push_back(Field::create_field<TYPE_STRING>(String("line1\n\"line2\"")));
    ASSERT_EQ(R"({"msg":"line1\n\"line2\""})",
              serialize(struct_type, Field::create_field<TYPE_STRUCT>(struct_val), true));
}

TEST(ToStringMethodTest, PropertyRfc8259BijectionAcross200RandomizedArrays) {
    auto nullable_str = std::make_shared<DataTypeNullable>(std::make_shared<DataTypeString>());
    auto arr_type = std::make_shared<DataTypeArray>(nullable_str);
    auto nested_arr_type =
            std::make_shared<DataTypeArray>(std::make_shared<DataTypeNullable>(arr_type));

    const std::vector<std::string> utf8_tokens = {"中文", "🚀", "é", "\"", "\\", "\n", "\r", "\t"};
    auto random_str = [&](std::mt19937_64& rng) {
        std::string s;
        size_t len = rng() % 18;
        for (size_t i = 0; i < len; ++i) {
            uint64_t kind = rng() % 4;
            if (kind == 0) {
                s.push_back(static_cast<char>(rng() % 0x20));
            } else if (kind == 1) {
                s += utf8_tokens[rng() % utf8_tokens.size()];
            } else {
                s.push_back(static_cast<char>(0x20 + (rng() % 95)));
            }
        }
        return s;
    };

    for (uint64_t seed = 1; seed <= 200; ++seed) {
        std::mt19937_64 rng(seed * 0x9E3779B97F4A7C15ULL);
        Array outer;
        std::vector<std::optional<std::vector<std::optional<std::string>>>> expected;
        size_t outer_len = rng() % 5;
        for (size_t i = 0; i < outer_len; ++i) {
            if (rng() % 5 == 0) {
                outer.push_back(Field());
                expected.emplace_back(std::nullopt);
                continue;
            }
            Array inner;
            std::vector<std::optional<std::string>> exp_inner;
            size_t inner_len = rng() % 6;
            for (size_t j = 0; j < inner_len; ++j) {
                if (rng() % 5 == 0) {
                    inner.push_back(Field());
                    exp_inner.emplace_back(std::nullopt);
                } else {
                    std::string val = random_str(rng);
                    inner.push_back(Field::create_field<TYPE_STRING>(val));
                    exp_inner.emplace_back(std::move(val));
                }
            }
            outer.push_back(Field::create_field<TYPE_ARRAY>(inner));
            expected.emplace_back(std::move(exp_inner));
        }

        auto col = nested_arr_type->create_column();
        col->insert(Field::create_field<TYPE_ARRAY>(outer));
        auto out = ColumnString::create();
        BufferWritable bw(*out);
        auto opts = DataTypeSerDe::get_default_format_options();
        opts.escape_nested_string_to_json = true;
        nested_arr_type->get_serde()->to_string(*col, 0, bw, opts);
        bw.commit();
        std::string encoded = out->get_data_at(0).to_string();

        rapidjson::Document doc;
        doc.Parse(encoded.data(), encoded.size());
        ASSERT_FALSE(doc.HasParseError()) << "seed=" << seed << " encoded=" << encoded;
        ASSERT_TRUE(doc.IsArray());
        ASSERT_EQ(expected.size(), doc.Size());
        for (size_t i = 0; i < expected.size(); ++i) {
            if (!expected[i].has_value()) {
                ASSERT_TRUE(doc[static_cast<rapidjson::SizeType>(i)].IsNull());
                continue;
            }
            const auto& arr_val = doc[static_cast<rapidjson::SizeType>(i)];
            ASSERT_TRUE(arr_val.IsArray());
            ASSERT_EQ(expected[i]->size(), arr_val.Size());
            for (size_t j = 0; j < expected[i]->size(); ++j) {
                const auto& elem = arr_val[static_cast<rapidjson::SizeType>(j)];
                if (!(*expected[i])[j].has_value()) {
                    ASSERT_TRUE(elem.IsNull());
                } else {
                    ASSERT_TRUE(elem.IsString());
                    ASSERT_EQ(*(*expected[i])[j],
                              std::string(elem.GetString(), elem.GetStringLength()));
                }
            }
        }
    }
}

TEST(ToStringMethodTest, ExtremeSize4MiBAnd10kElementArrayRfc8259Test) {
    auto nullable_str = std::make_shared<DataTypeNullable>(std::make_shared<DataTypeString>());
    auto arr_type = std::make_shared<DataTypeArray>(nullable_str);
    auto opts = DataTypeSerDe::get_default_format_options();
    opts.escape_nested_string_to_json = true;

    // 1. Single 4 MiB string containing quotes, backslashes, control chars 0x00..0x1F, and UTF-8.
    std::string four_mib;
    four_mib.reserve(4 * 1024 * 1024 + 64);
    for (int c = 0; c < 0x20; ++c) {
        four_mib.push_back(static_cast<char>(c));
    }
    const std::string chunk = "alpha\"beta\\gamma\n\t中文🚀";
    while (four_mib.size() < 4 * 1024 * 1024) {
        four_mib += chunk;
    }
    Array big_arr;
    big_arr.push_back(Field::create_field<TYPE_STRING>(four_mib));
    big_arr.push_back(Field()); // NULL
    big_arr.push_back(Field::create_field<TYPE_STRING>(String("")));
    big_arr.push_back(Field::create_field<TYPE_STRING>(String("null")));
    {
        auto col = arr_type->create_column();
        col->insert(Field::create_field<TYPE_ARRAY>(big_arr));
        auto out = ColumnString::create();
        BufferWritable bw(*out);
        arr_type->get_serde()->to_string(*col, 0, bw, opts);
        bw.commit();
        std::string encoded = out->get_data_at(0).to_string();
        rapidjson::Document doc;
        doc.Parse(encoded.data(), encoded.size());
        ASSERT_FALSE(doc.HasParseError());
        ASSERT_TRUE(doc.IsArray());
        ASSERT_EQ(4u, doc.Size());
        ASSERT_EQ(four_mib, std::string(doc[0].GetString(), doc[0].GetStringLength()));
        ASSERT_TRUE(doc[1].IsNull());
        ASSERT_EQ("", std::string(doc[2].GetString(), doc[2].GetStringLength()));
        ASSERT_EQ("null", std::string(doc[3].GetString(), doc[3].GetStringLength()));
    }

    // 2. 10,000-element array with mixed special strings and NULLs.
    Array wide_arr;
    wide_arr.reserve(10000);
    std::vector<std::optional<std::string>> expected_wide;
    expected_wide.reserve(10000);
    for (size_t i = 0; i < 10000; ++i) {
        if (i % 10 == 0) {
            wide_arr.push_back(Field());
            expected_wide.emplace_back(std::nullopt);
        } else {
            std::string val = "row_" + std::to_string(i) + "_\"q\"_\\b_\n";
            val.push_back(static_cast<char>(i % 0x20));
            val += "中文";
            wide_arr.push_back(Field::create_field<TYPE_STRING>(val));
            expected_wide.emplace_back(std::move(val));
        }
    }
    {
        auto col = arr_type->create_column();
        col->insert(Field::create_field<TYPE_ARRAY>(wide_arr));
        auto out = ColumnString::create();
        BufferWritable bw(*out);
        arr_type->get_serde()->to_string(*col, 0, bw, opts);
        bw.commit();
        std::string encoded = out->get_data_at(0).to_string();
        rapidjson::Document doc;
        doc.Parse(encoded.data(), encoded.size());
        ASSERT_FALSE(doc.HasParseError());
        ASSERT_TRUE(doc.IsArray());
        ASSERT_EQ(10000u, doc.Size());
        for (size_t i = 0; i < 10000; ++i) {
            const auto& elem = doc[static_cast<rapidjson::SizeType>(i)];
            if (!expected_wide[i].has_value()) {
                ASSERT_TRUE(elem.IsNull());
            } else {
                ASSERT_TRUE(elem.IsString());
                ASSERT_EQ(*expected_wide[i], std::string(elem.GetString(), elem.GetStringLength()));
            }
        }
    }

    // 3. 4-level nested ARRAY<ARRAY<ARRAY<ARRAY<STRING>>>> round-trip.
    auto l2 = std::make_shared<DataTypeArray>(std::make_shared<DataTypeNullable>(arr_type));
    auto l3 = std::make_shared<DataTypeArray>(std::make_shared<DataTypeNullable>(l2));
    auto l4 = std::make_shared<DataTypeArray>(std::make_shared<DataTypeNullable>(l3));
    Array a1;
    a1.push_back(Field::create_field<TYPE_STRING>(String("deep\"\\\n\x01🚀")));
    a1.push_back(Field());
    Array a2;
    a2.push_back(Field::create_field<TYPE_ARRAY>(a1));
    Array a3;
    a3.push_back(Field::create_field<TYPE_ARRAY>(a2));
    Array a4;
    a4.push_back(Field::create_field<TYPE_ARRAY>(a3));
    {
        auto col = l4->create_column();
        col->insert(Field::create_field<TYPE_ARRAY>(a4));
        auto out = ColumnString::create();
        BufferWritable bw(*out);
        l4->get_serde()->to_string(*col, 0, bw, opts);
        bw.commit();
        std::string encoded = out->get_data_at(0).to_string();
        rapidjson::Document doc;
        doc.Parse(encoded.data(), encoded.size());
        ASSERT_FALSE(doc.HasParseError());
        ASSERT_EQ(std::string("deep\"\\\n\x01🚀"),
                  std::string(doc[0][0][0][0].GetString(), doc[0][0][0][0].GetStringLength()));
        ASSERT_TRUE(doc[0][0][0][1].IsNull());
    }
}

TEST(ToStringMethodTest, M11Integration16MiBNestedAnd100kRowsAsanStressTest) {
    auto str_type = std::make_shared<DataTypeString>();
    auto nullable_str = std::make_shared<DataTypeNullable>(str_type);
    auto arr_type = std::make_shared<DataTypeArray>(nullable_str);
    auto nested_type =
            std::make_shared<DataTypeArray>(std::make_shared<DataTypeNullable>(arr_type));
    DataTypeSerDe::FormatOptions opts;
    opts.escape_nested_string_to_json = true;

    // 1. 16 MiB single-element nested ARRAY<ARRAY<STRING>> containing all ASCII 0x00..0x1F controls.
    std::string sixteen_mib;
    sixteen_mib.reserve(16 * 1024 * 1024 + 64);
    for (int c = 0; c < 0x20; ++c) {
        sixteen_mib.push_back(static_cast<char>(c));
    }
    const std::string pattern = "m11_asan_\"quote\"_\\slash_\n\r\t_中文🚀_";
    while (sixteen_mib.size() < 16 * 1024 * 1024) {
        sixteen_mib += pattern;
    }
    {
        Array inner;
        inner.push_back(Field::create_field<TYPE_STRING>(sixteen_mib));
        inner.push_back(Field());
        Array outer;
        outer.push_back(Field::create_field<TYPE_ARRAY>(inner));
        auto col = nested_type->create_column();
        col->insert(Field::create_field<TYPE_ARRAY>(outer));
        auto out = ColumnString::create();
        BufferWritable bw(*out);
        nested_type->get_serde()->to_string(*col, 0, bw, opts);
        bw.commit();
        std::string encoded = out->get_data_at(0).to_string();
        rapidjson::Document doc;
        doc.Parse(encoded.data(), encoded.size());
        ASSERT_FALSE(doc.HasParseError());
        ASSERT_TRUE(doc.IsArray());
        ASSERT_EQ(1u, doc.Size());
        ASSERT_EQ(2u, doc[0].Size());
        ASSERT_EQ(sixteen_mib.size(), doc[0][0].GetStringLength());
        ASSERT_EQ(0, memcmp(sixteen_mib.data(), doc[0][0].GetString(), sixteen_mib.size()));
        ASSERT_TRUE(doc[0][1].IsNull());
    }

    // 2. 100,000-row nested array MySQL RFC 8259 serialization stress under ASAN/LSAN/UBSAN.
    {
        auto col = arr_type->create_column();
        constexpr size_t kRows = 100000;
        for (size_t r = 0; r < kRows; ++r) {
            Array row_arr;
            std::string s = "row_" + std::to_string(r) + "_\"q\"\\b\n";
            s.push_back(static_cast<char>(r % 0x20));
            row_arr.push_back(Field::create_field<TYPE_STRING>(s));
            if (r % 5 == 0) {
                row_arr.push_back(Field());
            }
            col->insert(Field::create_field<TYPE_ARRAY>(row_arr));
        }
        auto out = ColumnString::create();
        for (size_t r = 0; r < kRows; ++r) {
            BufferWritable bw(*out);
            arr_type->get_serde()->to_string(*col, r, bw, opts);
            bw.commit();
            // Sample-verify 200 evenly spaced rows plus first and last rows via rapidjson.
            if (r == 0 || r == kRows - 1 || r % 500 == 0) {
                StringRef ref = out->get_data_at(r);
                rapidjson::Document doc;
                doc.Parse(ref.data, ref.size);
                ASSERT_FALSE(doc.HasParseError());
                ASSERT_TRUE(doc.IsArray());
                std::string exp = "row_" + std::to_string(r) + "_\"q\"\\b\n";
                exp.push_back(static_cast<char>(r % 0x20));
                ASSERT_EQ(exp, std::string(doc[0].GetString(), doc[0].GetStringLength()));
                if (r % 5 == 0) {
                    ASSERT_EQ(2u, doc.Size());
                    ASSERT_TRUE(doc[1].IsNull());
                } else {
                    ASSERT_EQ(1u, doc.Size());
                }
            }
        }
        ASSERT_EQ(kRows, out->size());
    }
}
} // namespace doris::vectorized
