<!--
Copyright (c) 2026
厦门市美亚柏科信息安全研究所有限公司
Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
SPDX-License-Identifier: LicenseRef-MassDB-Commercial
Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
Upstream and third-party components retain their respective licenses.
-->

# 授权发行环境验证

本目录保留两个可复用的离线发行与公钥清单校验工具（早期一次性 P0–P4 性能压测脚手架已清理）：

## 1. 离线密码学互通验证（`verify_release.py`）

`verify_release.py`（配合 `LicenseReleaseProbe.java`）在指定 JDK、OpenSSL 和实际 FE 发行目录上执行离线密码学互通检查。它不启动 FE/BE、不改服务器时间、不读取生产私钥，也不把临时测试公钥加入产品默认信任集。

```bash
python3 tools/license-checks/verify_release.py \
  --java-home /usr/lib/jvm/jdk-17.0.2 \
  --fe-lib output/massdb-sql-2.0.5-rc02-bin-arm64/fe/lib \
  --openssl /usr/bin/openssl \
  --package output/massdb-sql-2.0.5-rc02-bin-arm64.tar.gz \
  --report .build-records/license-release-check/report.json
```

验证内容包括：Java JCA Ed25519 与 OpenSSL 双向签发/验签互通、篡改与跨用途拒绝、信任清单按用途筛选，以及全部 Unicode scalar（`U+000000`–`U+10FFFF`）文本校验一致性。

## 2. 发行公钥清单核验（`review_public_trust.py`）

`review_public_trust.py`（配合 `LicensePublicTrustProbe.java`）只读核验实际交付 FE JAR 与公开信任清单中的公钥用途、SPKI 指纹及换钥保留约束。离线单元测试：

```bash
python3 -m unittest discover -s tools/license-checks -p 'test_*.py' -v
```
