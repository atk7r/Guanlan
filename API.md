# 测绘平台 API 字段参考

本文沉淀 FOFA / Quake / 零零信安(0.zone) / 奇安信鹰图(hunter) 四个测绘平台的 API 返回字段，
作为「合规化(normalizer) + 去重」两阶段的实现依据。

- **合规阶段**：每平台一个 normalizer，原始返回 → 统一格式（`sources_raw` 全字段保存 + 派生层）。
- **去重阶段**：按 `canonical_key` 合并，相同去重、不同保留。
- **全字段保存原则**：`sources_raw[平台] = 整个原始 dict`（body/banner 等大文本截断），
  不逐字段映射，避免漏平台新增/冷门字段。派生层只是额外抽取，不替代原始保存。

---

## 0. 统一派生契约（四平台映射到同名字段）

| 派生字段 | 类型 | 用途 |
|---|---|---|
| `ip` `port` `host` `protocol` `transport` | - | 资产身份 / 去重键 |
| `canonical_key` | str | 去重键：`host` + 归一端口(80/443→无) |
| `title` `status_code` `server` `products` `favicon_hash` | - | 识别 / 展示 |
| `owner_unit` `icp_licence` | str | 归属（备案单位）|
| `product_types` `product_catalogs` `product_vendors` | list | 产品业务类型（产品即角色）|
| `cname` `dns_a` `dns_is_wildcard` `scene` `rdns` | - | CDN / 托管判断 |
| `cert_sans` | list | 证书 SAN，关联 / 绕过 |
| `org` `asn` `isp` `asname` `country` `province` `city` | - | 网络 / 地理归属 |
| `page_types` `image_tags` | list | 业务线索 |
| `last_seen` | str | 时间 |
| `sources` `merged` `sources_raw` | - | 去重阶段统一加 |

### 去重键规则（canonical_key）
```
port 为空 或 port∈{80,443}  → key = host
否则                         → key = host:port
```
- `:443`/`:80`/无port/`http(s)://` 四形态归一为同一 key（仅 80/443 归一）。
- `:8080`/`:3306` 等非 web 端口保留 `host:port`，各自独立。

### 字段合并规则（去重阶段）
- 集合字段（products/tags/sources/cert_sans）→ 并集去重。
- 标量字段 → 相同去重、不同保留（单值存标量，冲突升级为 `{值:[源]}` + `conflicts` 标记）。
- 不裁、不判语义对错；被舍值仍在 `sources_raw` 可追溯。

### 截断策略（全字段保存的例外）
大文本只存摘要/截断：`body` / `cert(PEM)` / `response` / `tls.handshake_log.*.raw` /
`favicon.data` / `images.data`(base64) / `banner` 全文。结构化字段全留。

---

## 1. Quake（360）

- 接口：`POST https://quake.360.net/api/v3/search/quake_service`（服务数据）
- Header：`X-QuakeToken`、`Content-Type: application/json`
- 深度翻页：`/api/v3/scroll/quake_service`（pagination_id）
- 可筛选字段：`GET /api/v3/filterable/field/quake_service`
- **注册用户 ≠ 会员**：注册仅回 `ip/port/hostname/transport/asn/org/service.name/location.*_cn/service.http.{host,title,server}`；
  `components/cert/body/favicon/icp/response/tls/domain/status_code` 等需会员。全字段保存靠整体存 dict 自适应。

### 服务数据 (quake_service) 完整字段树（基于真实 payload）
```
顶层: ip port hostname domain org asn transport time id is_ipv6
      components[] images[] location{} service{}

components[]: product_name_cn product_name_en product_type[] product_catalog[]
              product_level product_vendor version id

images[]: md5 tags[] mime width height data(base64) s3_url

location: country_cn/en country_code province_cn/en city_cn/en district_cn/en
          street_cn/en isp owner asname scene_cn/en gps[lon,lat] radius

service: name response response_hash cert(PEM) version
         tls-jarm{jarm_hash, jarm_ans[]}
         dns{a[], cname[], is_wildcard, support_ipv6}        ← CDN线索
         http{...}  tls{...}

service.http: host title status_code server path
              body(超大) html_hash response_headers meta_keywords x_powered_by
              robots robots_hash sitemap sitemap_hash
              http_load_url[] http_load_count
              page_type[] page_type_2[] page_type_keyword[]
              header_order_hash dom_tree{dom_hash,simhash} cookie_element{order_hash,simhash}
              favicon{hash, location, data, s3_url}
              link{img[], script[], other[]}  每项{is_inner,url,md5}
              icp{licence, update_time, is_expired, leader_name, domain,
                  content_type_name, limit_access,
                  main_licence{licence, unit, nature}}        ← 备案单位(归属)

service.tls: ja3s ja4s common_name_wildcard two_way_authentication
             version[] validation{matches_domain, browser_trusted}
             handshake_log{
               client_hello{server_name, version{name,value}}
               server_hello{cipher_suite{name,hex,value}, supported_versions, version}
               server_certificates{
                 chain[]{raw, parsed{issuer_dn,subject_dn,signature,fingerprint_sha256}}
                 certificate{raw, parsed{
                   subject{country,province,locality,organization,common_name}
                   issuer{} serial_number version validation_level
                   validity{start,end,length} names[] fingerprint_sha256/sha1
                   subject_key_info{} extensions{
                     subject_alt_name{dns_names[]}          ← 证书SAN
                     key_usage extended_key_usage authority_key_id subject_key_id
                     crl_distribution_points[] certificate_policies[]
                     signed_certificate_timestamps[] authority_info_access}}}}}
```

### 主机数据 (quake_host) 字段（更简）
```
ip hostname org asn os_name os_version is_ipv6 time id
location{...同上，含 owner/gps/street}
services[]{port, name, transport, product, components[], cert, version, tags, service_id, time}
```

### Quake 派生映射（30 字段）
| 派生 | Quake 路径 |
|---|---|
| ip / port / transport | `ip` / `port` / `transport` |
| host | `service.http.host` → `domain` → `hostname` |
| protocol | `service.name` |
| title / status_code / server | `service.http.title` / `.status_code` / `.server`(常空) |
| products | `components[].product_name_cn`(+_en) |
| product_types / product_catalogs / product_vendors | `components[].product_type` / `.product_catalog` / `.product_vendor` |
| favicon_hash | `service.http.favicon.hash` |
| owner_unit / icp_licence | `service.http.icp.main_licence.unit` / `.icp.licence` |
| cname / dns_a / dns_is_wildcard | `service.dns.cname` / `.a` / `.is_wildcard` |
| scene / rdns | `location.scene_cn` / `hostname` |
| cert_sans | `service.tls…extensions.subject_alt_name.dns_names` |
| org / asn / isp / asname | `org` / `asn` / `location.isp` / `location.asname` |
| country / province / city | `location.country_cn` / `.province_cn` / `.city_cn` |
| page_types / image_tags | `service.http.page_type` / `images[].tags` |
| last_seen | `time` |

### 关键发现（确定性信号）
- `service.http.server` **常为空** → 产品识别必须靠 `components`，不能靠 server。
- **Quake 自带 CDN/托管判断字段**，不必额外 cdncheck：`dns.cname` + `dns.is_wildcard` +
  `location.scene_cn`(数据中心) + `hostname`(IDC 反解)。
- **归属用 `icp.main_licence.unit`**（备案单位）比域名猜归属可靠。
- 真实样例：`passport2.jssvc.edu.cn`（学校"SSO"）实为超星(chaoxing) 托管，IP 在廊坊电信 IDC，
  cname 指向 chaoxing.com —— 典型"看着核心、实为第三方/CDN"。

---

## 2. FOFA

- 接口：`https://fofa.info/api/v1/search/all`，`fields` 参数控制返回列（逗号分隔）。
- **返回格式**：`results` 为**二维数组**，每行字段顺序 == 请求 `fields` 顺序（无字段名，靠顺序对齐）。
  顶层还有 `size`(总数) `page` `mode` `query` `consumed_fpoint`。
- 现有代码 fields：`host,ip,port,protocol,title,server`（偏少，建议按下方必要字段补全）。

### 必要 fields（建议请求参数，按用途分组）
```
host,ip,port,protocol,domain,                          # 身份 / 去重键
title,server,product,product_category,version,         # 识别 / 产品
icp,as_organization,                                   # 归属
cname,cname_domain,certs_subject_cn,jarm,icon_hash,    # CDN / 关联
as_number,country_name,region,city,os,lastupdatetime   # 网络 / 地理 / 时间
```
（`banner`/`header`/`body` 可选，大文本需截断）

### 完整 fields 列表（官方）
```
ip port protocol country country_name region city longitude latitude
as_number as_organization host domain os server icp title jarm header banner
base_protocol link cname cname_domain product product_category version
lastupdatetime icon_hash icon fid structinfo body
certs_issuer_org certs_issuer_cn certs_subject_org certs_subject_cn
certs_valid tls_ja3s tls_version header_hash body_hash
```

### 真实样例（domain="jssvc.edu.cn", mode=extended）
```
fields 顺序 = [host, ip, port, title, server, protocol]
["https://djphjvipcard-cnki-net.vpnstaff.jssvc.edu.cn","121.236.219.34","443","aTrust","Sangine","https"]
["https://aei-pitt-edu.profile-vpn.jssvc.edu.cn",      "121.236.219.34","443","aTrust","Sangine","https"]
["https://vpn-git.jssvc.edu.cn",                       "121.236.219.34","443","aTrust","Sangine","https"]
```
**全部子域同 IP `121.236.219.34`、`server=Sangine`、`title=aTrust`** → 深信服 aTrust 零信任/WebVPN 网关。
反代子域还原外部资源：`...cnki-net.vpnstaff`→知网、`aei-pitt-edu.profile-vpn`→匹兹堡大学。
→ **WebVPN 折叠要处理的活样本。**

### WebVPN / 零信任网关识别确定性信号（FOFA）
- 同一 `ip` 下大量子域聚集；
- `server=Sangine` / `title=aTrust` / `product=Sangfor aTrust`（深信服零信任）；
- 子域名形如 `<改写>.<vpn网关后缀>.<root>`（vpnstaff / vpnchef / profile-vpn…）。
→ 网关识别可直接靠 `server`/`product` 字段，不必只靠结构聚类。

### FOFA 派生映射
| 派生 | FOFA 字段 |
|---|---|
| host / domain / ip / port / protocol | `host` / `domain` / `ip` / `port` / `protocol`(+`base_protocol`) |
| title / server | `title` / `server` |
| products | `product` / `product_category` / `version` |
| cert_sans | `certs_subject_cn` |
| cname | `cname` / `cname_domain` |
| icp / owner | `icp` / `as_organization` |
| asn / country / city | `as_number` / `country_name` / `city` |
| favicon_hash | `icon_hash` |
| 大文本(截断) | `body` / `banner` / `header` |

---

## 3. 奇安信鹰图（hunter）

- 接口：`https://hunter.qianxin.com/openApi/search`，search 语法 base64url 编码。
- 返回结构：`{code, data{...}, message}`；`data` = `{account_type, total, time, arr[], consume_quota, rest_quota, syntax_prompt}`。
- 资产在 `data.arr[]`（**有字段名的对象**，非二维数组）。

### arr[] 完整字段（真实 payload）
```
ip port domain url protocol base_protocol
web_title status_code header header_server banner          # header/banner 为响应头/体文本
component[]{name, version}  os
company number icp_exception                                # 归属/备案
cert_sha256 ssl_certificate                                 # 证书指纹 + 证书全文(含SAN)
as_org isp country province city
is_web is_risk_protocol  asset_tag ip_tag  updated_at
```

### 必要 fields（按用途）
```
ip,port,domain,url,protocol,base_protocol     身份/去重
web_title,status_code,header_server,component 识别/产品
company,number,as_org                         归属
cert_sha256,ssl_certificate,is_web            CDN/关联(SAN在ssl_certificate)
isp,country,province,city,updated_at          网络/地理/时间
```

### 真实样例（domain="jssvc.edu.cn", total=154）—— WebVPN 反代活样本
全部 `*.vpn.jssvc.edu.cn`，同 IP `219.219.169.6`、`component="SANGFOR 深信服 SSL VPN"`、
证书 CN=`*.vpn.jssvc.edu.cn`、`web_title="Welcome"` → **深信服 SSL VPN 网关**。反解（剥 `-s` https 标记 → `-`换`.` → PSL 判 eTLD+1 vs root）：
```
jwxt-jssvc-edu-cn-s        → jwxt.jssvc.edu.cn          内部(教务)
authserver-jssvc-edu-cn-s  → authserver.jssvc.edu.cn    内部(认证)
ehall-jssvc-edu-cn(-s)     → ehall.jssvc.edu.cn         内部(一站式)
ad-cnki-net-s / www-cnki-net-s → ad/www.cnki.net        外部(知网)
turing-captcha-gtimg-com-s → turing.captcha.gtimg.com   外部(腾讯)
p-ananas-chaoxing-com      → p.ananas.chaoxing.com      外部(超星)
www.vpn.jssvc.edu.cn       → 网关本体
```

### 归属陷阱（重要）
反代子域的 `company`=苏州职大、`number`=苏ICP备06022957号、`ssl_certificate` 主体都是**网关(学校)的**，
**不反映被代理资源**（cnki/chaoxing/gtimg 实为外部）。
→ **WebVPN 反代子域的内外判定必须靠「反解域名 + PSL」，不能靠 company/icp/cert**（这些只对普通资产可靠）。

### hunter 派生映射
| 派生 | hunter 字段 |
|---|---|
| ip / port / host / protocol | `ip` / `port` / `domain` / `protocol`(+`base_protocol`) |
| title / status_code / server | `web_title` / `status_code` / `header_server` |
| products | `component[].name`(+version) |
| owner_unit / icp / org | `company` / `number` / `as_org` |
| cert_sans | `ssl_certificate`(解析 SAN) |
| os | `os` |
| isp / country / province / city | `isp` / `country` / `province` / `city` |
| last_seen | `updated_at` |
| 大文本(截断) | `banner` / `ssl_certificate` / `header` |

> `is_web` 可辅助 web/非web 判断；`is_risk_protocol` 为风险协议标记。

---

## 4. 零零信安（0.zone）

- 接口：`https://0.zone/api/data/`，参数 `query/query_type/page/pagesize(≤40)/zone_key_id`，需付费会员。
- 返回结构：`{code, message, page, pagesize, total, next, sort, data[], today_api_search_count}`，资产在 `data[]`（有字段名对象）。

### data[] 完整字段（真实 payload）
```
_id ip ip_addr port url redirect_url url_analyzer protocol service
title status_code
server_name server_version server_brand          # ⚠ server_name 是协议(https)不是中间件
component cms app_name app_version app_brand
framework_name framework_version framework_brand
js_framework_name js_framework_version js_framework_brand
os os_name os_version os_brand banner_os device_type
company group beian operator
asn asn_org cname ssl_hostname hostname is_cdn
country province city area continent latitude longitude
risk_score accuracy tags counterfeit toplv_domain url_directory leak
icon_md5_base64[{md5,base64}]
banner html_banner res_header                     # 大文本→截断
ssl_certificate(crt URL)
ssl_info{start_date end_date subject_cn subject_org subject_email
         issuer_cn issuer_org issuer_email detail(PEM)}
explore_timestamp timestamp
```

### 必要 fields（按用途）
```
ip,ip_addr,port,url,protocol,service                              身份/去重
title,status_code,component,cms,framework_name,icon_md5_base64    识别/产品/favicon
company,beian,ssl_info.subject_org                               归属
is_cdn,cname,ssl_hostname,ssl_info                               CDN/关联(SAN在ssl_info.detail)
asn,asn_org,operator,country,province,city,timestamp            网络/地理/时间
```

### 真实样例（domain="jssvc.edu.cn", total=4）
`www` 主站真实 IP：`219.219.169.172` / `58.211.123.166` 各 443/80（同 title=苏州职业技术大学、
同 favicon md5、同证书 `*.jssvc.edu.cn`、redirect→www.jssvc.edu.cn）。
→ 去重后 80/443 归一 = **2 条 IP**（同业务多线路；IP 维度本就分开，业务合并交 report 语义层）。
`is_cdn=0`、`ssl_info.subject_org=苏州市职业大学`、`beian=苏ICP备06022957号-1`。

### 两个坑
- **`server_name` 是协议(https/http)，不是中间件**！中间件(nginx) 在 `banner` 里，需从 banner 解析。
  （现有代码 `_metadata` 把 server_name 当 server，**需修正**。）
- `company` 常空，归属优先用 `ssl_info.subject_org` + `beian`。

### 0.zone 派生映射
| 派生 | 0.zone 字段 |
|---|---|
| ip / port / protocol | `ip`(`ip_addr`) / `port` / `protocol`(`service`) |
| host | `url` 取 host / `ssl_hostname` |
| title / status_code | `title` / `status_code` |
| server(中间件) | `banner` 解析（**非** `server_name`）|
| products | `component` / `cms` / `app_name` / `framework_name` |
| owner_unit / icp | `company` 或 `ssl_info.subject_org` / `beian` |
| cert_sans | `ssl_info.detail`(解析 SAN) / `ssl_hostname` |
| cname / cdn | `cname` / `is_cdn` |
| favicon_hash | `icon_md5_base64[].md5` |
| asn / org | `asn` / `asn_org` |
| country / province / city | `country` / `province` / `city` |
| last_seen | `timestamp`(`explore_timestamp`) |
| 大文本(截断) | `html_banner` / `banner` / `res_header` / `ssl_info.detail` |

> 0.zone 自带 `is_cdn` 字段，直接作 CDN 判定（本样例 is_cdn=0）。

### 查询语法（site 模块）

0.zone 的 `query_type: "site"` 支持 `&&`（AND）和 `||`（OR）逻辑运算符。
`=` 为模糊匹配，`==` 为精确匹配。含特殊字符的值用双引号包裹。

| 字段 | 语法 | 说明 |
|------|------|------|
| URL/子域名 | `url=nuist.edu.cn` | 域名模糊搜索 |
| 根域名精确 | `root_domain==nuist.edu.cn` | 精确匹配根域 |
| 网页标题 | `title=登录`（模糊）/ `title==CAS`（精确） | 中文标题建议用 `=` 防漏 |
| IP | `ip=1.1.1.1` | |
| 端口 | `port=80` | |
| 服务 | `service=http` | |
| HTML原文 | `html_banner==value` | |
| Banner | `banner=value` | |
| 组件 | `component=nginx` / `component==tomcat` | |
| 状态码 | `status_code=200` | |
| 国家/省/市 | `country=中国` / `province=北京` / `city=北京` | |
| 所属公司 | `group=value` | |
| 备案号 | `beian=value` | |
| APP名称 | `app_name=value` | |

组合示例：
```
nuist.edu.cn                                          → 裸域名作为关键词搜索
url=nuist.edu.cn                                      → URL 模糊搜索
root_domain==nuist.edu.cn                             → 根域名精确搜索
root_domain==nuist.edu.cn&&title==统一身份认证         → 组合条件
```

### 代码对照（`query_builder.py` `_zerozone_field` vs API 文档）

| key | 代码生成 | API 文档 | 差异 |
|-----|---------|----------|------|
| `domain` | `str(value)` 裸字符串 | `url=value` 或 `root_domain==value` | ❌ 缺字段前缀 |
| `title` | `title=={v}` | `title={v}`(模糊) / `title=={v}`(精确) | ⚠️ 始终精确，中文易漏 |
| `service` | `service=={v}` | `service=http`(单`=`) | ⚠️ 用了 `==` |
| `port` | `port={v}` | `port=80` | ✅ |
| `ip` | `ip={v}` | `ip=1.1.1.1` | ✅ |
| `server` | `server_name=={v}` | API 未见 `server_name` 字段 | ❓ |
| `body` | `html_banner=={v}` | `html_banner==value` | ✅ |
| `url`/`host` | `url=={v}` | `url=value` | ⚠️ 用了 `==` |

### 响应码判断（`zerozone.py:135`）

```python
if data.get("code") not in (0, "0", None):  # ← 当前代码
```

**疑似 bug**：根据 CSDN 官方示例，成功响应的 `code` 字段为 `200`（非 `0`）：
```python
if response_json['code'] != 200:  # ← 官方示例
```

若 API 确实返回 `code: 200`，则当前判断会将所有成功响应误判为错误，导致 `_parse_zerozone_results` 始终返回空列表。**需用真实 API 响应确认后修正。**

---

## 来源
- FOFA API fields：https://en.fofa.info/api
- Quake API：https://quake.360.net/quake/ （服务数据接口 `/api/v3/search/quake_service`）
- 奇安信鹰图 hunter：https://hunter.qianxin.com/
- 零零信安 0.zone：https://0.zone/

> Quake 字段树基于真实 payload（目标 `jssvc.edu.cn`）整理，最权威；
> FOFA fields 为官方完整列表；hunter 为真实返回样例；0.zone 为代码已知字段，待真实样例校准。
