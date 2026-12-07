# AWID 2 — mapping evidence and limitations

Verified on 2026-12-04 against the supplied model feature artifact and Windows TShark 5.0.0. This document distinguishes a verified schema/field contract from independent traffic parity, which remains pending.

## Authoritative schema

- Publisher: [AWID 2](https://icsdweb.aegean.gr/awid/awid2). The released CLS layout has 154 predictors plus a final class, indexed from zero. No `frame.number` column occurs in this layout.
- Column names were transcribed from the archived original university attributes table below. Draft/thesis layouts with 156 columns must not be substituted.
- Order comes from `saved_models/model_features.pkl`, not from sorting feat_N names. The bundled manifest resolves each retained position against the publisher table.
- AWID3, CIC-Bell-DNS, WSN-DS and Ethernet/IP flow CSVs are different schemas. Equal column counts alone do not establish semantic compatibility.

Source snapshots (SHA-256 identifies the actual bytes retrieved during verification):

- [attributes.html](https://web.archive.org/web/20170404053600id_/http://icsdweb.aegean.gr:80/awid/attributes.html) — `0c43131b8b2bfaa1cfe4a514abec37f626d924fefcc348736ff5fef2e5178896`
- [packet-ieee80211.c](https://github.com/wireshark/wireshark/blob/wireshark-1.10.14/epan/dissectors/packet-ieee80211.c) — `b5c0c6ace722a6802cca7413a8ce5e817fb0f1a91670051e73d91e91ab009246`
- [packet-ieee80211.c](https://github.com/wireshark/wireshark/blob/wireshark-1.12.13/epan/dissectors/packet-ieee80211.c) — `b805ba7a410cc32fc19cef073143b12763dd9b826d07a18c4ee25d61a501b931`
- [packet-ieee80211.c](https://github.com/wireshark/wireshark/blob/v5.0.0/epan/dissectors/packet-ieee80211.c) — `7183bbc2efb2e7f8566df5ff301583b3ff4ceb41d911e4bff2e985de23b437c1`
- [packet-ieee80211-radiotap.c](https://github.com/wireshark/wireshark/blob/wireshark-1.10.14/epan/dissectors/packet-ieee80211-radiotap.c) — `105351049b302cb41166dd76a132d20e9c83b3777a29bd8d9772650697523743`
- [packet-ieee80211-radiotap.c](https://github.com/wireshark/wireshark/blob/v5.0.0/epan/dissectors/packet-ieee80211-radiotap.c) — `ce031f0b92e3ceee6336d857eb218e334956f3ffe1ff0aa9ded3f39d771fc141`

Wireshark field/type histories: [management fields](https://www.wireshark.org/docs/dfref/w/wlan_mgt.html), [current WLAN fields](https://www.wireshark.org/docs/dfref/w/wlan.html), [Radiotap fields](https://www.wireshark.org/docs/dfref/r/radiotap.html). The source code, not a prefix substitution alone, establishes the special cases below.

## Numeric representation and missing data

- TShark booleans `True`/`False` (or `1`/`0`) become numeric 1/0. This is a representation conversion of observed bits, not missing-value filling.
- Decimal and `0x` hexadecimal scalars retain their numeric value. Country environment is the numeric byte (for example ASCII I is 73), not a categorical encoding invented by the analyzer.
- TKIP/CCMP IVs must be the original `0x` plus 12 hex digits emitted by the dissector. No MAC-address/string hashing or arbitrary text encoding is used.
- The inference engine then applies the existing numeric conversion and float32 precision, exactly as for the original CSV path.
- An empty *observed* field becomes NaN. A missing extractor column, missing registered TShark field, changed type or unverified tool version blocks processing. These states are different.
- Multiple occurrences, even equal ones, are rejected. The old scalar training columns provide no verified rule for taking the first value, averaging, or flattening aggregated frames.
- Entirely missing CSV rows stay `insufficient_data` with no predicted class. Per-row feature coverage and low confidence remain explicit.

## Reconstructed historical fields

- CFP AP capability (feat_91): when the observed 16-bit capability word has ESS=1, use `(word & 0x020c) >> 2`. The old dissector emits no AP field for a STA (ESS=0), so that value remains NaN. The historical mask is intentionally non-contiguous.
- PBCC, agility, DSSS-OFDM and delayed/immediate block ACK (feat_94/95/100/101/102): use the exact old masks 0x0040, 0x0080, 0x2000, 0x4000 and 0x8000 on the observed capability word. An absent capability word stays NaN. Modern interpretations of these bits are not substituted for the old AWID meanings.
- Starting sequence (feat_116): `wlan_mgt.fixed.sequence` became `wlan.fixed.ssc.sequence`; both dissectors use mask 0xfff0 and produce the 12-bit sequence number, not the complete sequence-control word.
- TPC margin (feat_138): old Wireshark emitted the second TPC byte as signed Link Margin even in beacon/probe response. Version 5.0 calls it `wlan.tpcrep.reserved` there. Use that observed signed byte only for subtype 8/5; other frames use `wlan.tpcrep.link_mrg`. Conflicting observations are rejected. The integration fixture caught this semantic change before acceptance.
- Channel type CCK/OFDM became channel flags with the same masks 0x0020/0x0040. Short preamble was renamed. Radiotap datarate remains Mb/s (legacy byte / 2 and supported HT derivation); frequency is MHz, antenna signal is signed dBm. Beacon interval remains the raw TU count, not milliseconds. Frame/capture lengths and data.len are byte counts.

## All 75 retained features

Every row has publisher-index and dissector evidence. Runtime additionally requires TShark 5.0.x and the exact registered types. The 75 model features share some source fields; the number of distinct TShark columns is therefore different.

| Model feature (zero based) | Publisher AWID field | TShark 5.0 source | Numeric conversion |
|---|---|---|---|
| feat_7 | frame.len | frame.len | scalar; FT_UINT32 |
| feat_8 | frame.cap_len | frame.cap_len | scalar; FT_UINT32 |
| feat_13 | radiotap.length | radiotap.length | scalar; FT_UINT16 |
| feat_14 | radiotap.present.tsft | radiotap.present.tsft | scalar; FT_BOOLEAN |
| feat_15 | radiotap.present.flags | radiotap.present.flags | scalar; FT_BOOLEAN |
| feat_17 | radiotap.present.channel | radiotap.present.channel | scalar; FT_BOOLEAN |
| feat_19 | radiotap.present.dbm_antsignal | radiotap.present.dbm_antsignal | scalar; FT_BOOLEAN |
| feat_25 | radiotap.present.antenna | radiotap.present.antenna | scalar; FT_BOOLEAN |
| feat_28 | radiotap.present.rxflags | radiotap.present.rxflags | scalar; FT_BOOLEAN |
| feat_46 | radiotap.datarate | radiotap.datarate | scalar; FT_FLOAT |
| feat_47 | radiotap.channel.freq | radiotap.channel.freq | scalar; FT_UINT32 |
| feat_49 | radiotap.channel.type.cck | radiotap.channel.flags.cck | scalar; FT_BOOLEAN |
| feat_50 | radiotap.channel.type.ofdm | radiotap.channel.flags.ofdm | scalar; FT_BOOLEAN |
| feat_60 | radiotap.dbm_antsignal | radiotap.dbm_antsignal | scalar; FT_INT8 |
| feat_63 | wlan.fc.type_subtype | wlan.fc.type_subtype | scalar; FT_UINT16 |
| feat_65 | wlan.fc.type | wlan.fc.type | scalar; FT_UINT8 |
| feat_66 | wlan.fc.subtype | wlan.fc.subtype | scalar; FT_UINT8 |
| feat_67 | wlan.fc.ds | wlan.fc.ds | scalar; FT_UINT8 |
| feat_68 | wlan.fc.frag | wlan.fc.frag | scalar; FT_BOOLEAN |
| feat_69 | wlan.fc.retry | wlan.fc.retry | scalar; FT_BOOLEAN |
| feat_70 | wlan.fc.pwrmgt | wlan.fc.pwrmgt | scalar; FT_BOOLEAN |
| feat_71 | wlan.fc.moredata | wlan.fc.moredata | scalar; FT_BOOLEAN |
| feat_72 | wlan.fc.protected | wlan.fc.protected | scalar; FT_BOOLEAN |
| feat_80 | wlan.frag | wlan.frag | scalar; FT_UINT16 |
| feat_83 | wlan.ba.control.ackpolicy | wlan.ba.control.ackpolicy | scalar; FT_BOOLEAN |
| feat_89 | wlan_mgt.fixed.capabilities.ess | wlan.fixed.capabilities.ess | scalar; FT_BOOLEAN |
| feat_90 | wlan_mgt.fixed.capabilities.ibss | wlan.fixed.capabilities.ibss | scalar; FT_BOOLEAN |
| feat_91 | wlan_mgt.fixed.capabilities.cfpoll.ap | wlan.fixed.capabilities | historical mask 0x020c >> 2; ESS only |
| feat_92 | wlan_mgt.fixed.capabilities.privacy | wlan.fixed.capabilities.privacy | scalar; FT_BOOLEAN |
| feat_93 | wlan_mgt.fixed.capabilities.preamble | wlan.fixed.capabilities.short_preamble | scalar; FT_BOOLEAN |
| feat_94 | wlan_mgt.fixed.capabilities.pbcc | wlan.fixed.capabilities | historical mask 0x0040; boolean |
| feat_95 | wlan_mgt.fixed.capabilities.agility | wlan.fixed.capabilities | historical mask 0x0080; boolean |
| feat_96 | wlan_mgt.fixed.capabilities.spec_man | wlan.fixed.capabilities.spec_man | scalar; FT_BOOLEAN |
| feat_97 | wlan_mgt.fixed.capabilities.short_slot_time | wlan.fixed.capabilities.short_slot_time | scalar; FT_BOOLEAN |
| feat_98 | wlan_mgt.fixed.capabilities.apsd | wlan.fixed.capabilities.apsd | scalar; FT_BOOLEAN |
| feat_99 | wlan_mgt.fixed.capabilities.radio_measurement | wlan.fixed.capabilities.radio_measurement | scalar; FT_BOOLEAN |
| feat_100 | wlan_mgt.fixed.capabilities.dsss_ofdm | wlan.fixed.capabilities | historical mask 0x2000; boolean |
| feat_101 | wlan_mgt.fixed.capabilities.del_blk_ack | wlan.fixed.capabilities | historical mask 0x4000; boolean |
| feat_102 | wlan_mgt.fixed.capabilities.imm_blk_ack | wlan.fixed.capabilities | historical mask 0x8000; boolean |
| feat_103 | wlan_mgt.fixed.listen_ival | wlan.fixed.listen_ival | scalar; FT_UINT16 |
| feat_105 | wlan_mgt.fixed.status_code | wlan.fixed.status_code | scalar; FT_UINT16 |
| feat_107 | wlan_mgt.fixed.beacon | wlan.fixed.beacon | scalar; FT_UINT32 |
| feat_108 | wlan_mgt.fixed.aid | wlan.fixed.aid | scalar; FT_UINT16 |
| feat_109 | wlan_mgt.fixed.reason_code | wlan.fixed.reason_code | scalar; FT_UINT16 |
| feat_110 | wlan_mgt.fixed.auth.alg | wlan.fixed.auth.alg | scalar; FT_UINT16 |
| feat_111 | wlan_mgt.fixed.auth_seq | wlan.fixed.auth_seq | scalar; FT_UINT16 |
| feat_112 | wlan_mgt.fixed.category_code | wlan.fixed.category_code | scalar; FT_UINT16 |
| feat_114 | wlan_mgt.fixed.chanwidth | wlan.fixed.chanwidth | scalar; FT_UINT8 |
| feat_116 | wlan_mgt.fixed.sequence | wlan.fixed.ssc.sequence | scalar; FT_UINT16 |
| feat_119 | wlan_mgt.ds.current_channel | wlan.ds.current_channel | scalar; FT_UINT8 |
| feat_120 | wlan_mgt.tim.dtim_count | wlan.tim.dtim_count | scalar; FT_UINT8 |
| feat_121 | wlan_mgt.tim.dtim_period | wlan.tim.dtim_period | scalar; FT_UINT8 |
| feat_122 | wlan_mgt.tim.bmapctl.multicast | wlan.tim.bmapctl.multicast | scalar; FT_BOOLEAN |
| feat_123 | wlan_mgt.tim.bmapctl.offset | wlan.tim.bmapctl.offset | scalar; FT_UINT8 |
| feat_124 | wlan_mgt.country_info.environment | wlan.country_info.environment | scalar; FT_UINT8 |
| feat_125 | wlan_mgt.rsn.version | wlan.rsn.version | scalar; FT_UINT16 |
| feat_126 | wlan_mgt.rsn.gcs.type | wlan.rsn.gcs.type | scalar; FT_UINT8 |
| feat_127 | wlan_mgt.rsn.pcs.count | wlan.rsn.pcs.count | scalar; FT_UINT16 |
| feat_128 | wlan_mgt.rsn.akms.count | wlan.rsn.akms.count | scalar; FT_UINT16 |
| feat_130 | wlan_mgt.rsn.capabilities.preauth | wlan.rsn.capabilities.preauth | scalar; FT_BOOLEAN |
| feat_131 | wlan_mgt.rsn.capabilities.no_pairwise | wlan.rsn.capabilities.no_pairwise | scalar; FT_BOOLEAN |
| feat_132 | wlan_mgt.rsn.capabilities.ptksa_replay_counter | wlan.rsn.capabilities.ptksa_replay_counter | scalar; FT_UINT16 |
| feat_133 | wlan_mgt.rsn.capabilities.gtksa_replay_counter | wlan.rsn.capabilities.gtksa_replay_counter | scalar; FT_UINT16 |
| feat_134 | wlan_mgt.rsn.capabilities.mfpr | wlan.rsn.capabilities.mfpr | scalar; FT_BOOLEAN |
| feat_135 | wlan_mgt.rsn.capabilities.mfpc | wlan.rsn.capabilities.mfpc | scalar; FT_BOOLEAN |
| feat_136 | wlan_mgt.rsn.capabilities.peerkey | wlan.rsn.capabilities.peerkey | scalar; FT_BOOLEAN |
| feat_137 | wlan_mgt.tcprep.trsmt_pow | wlan.tpcrep.trsmt_pow | scalar; FT_INT8 |
| feat_138 | wlan_mgt.tcprep.link_mrg | wlan.tpcrep.link_mrg / wlan.tpcrep.reserved | signed byte; reserved alias only in beacon/probe response |
| feat_140 | wlan.wep.key | wlan.wep.key | scalar; FT_UINT8 |
| feat_142 | wlan.tkip.extiv | wlan.tkip.extiv | scalar; FT_STRING |
| feat_143 | wlan.ccmp.extiv | wlan.ccmp.extiv | scalar; FT_STRING |
| feat_144 | wlan.qos.tid | wlan.qos.tid | scalar; FT_UINT16 |
| feat_145 | wlan.qos.priority | wlan.qos.priority | scalar; FT_UINT16 |
| feat_147 | wlan.qos.ack | wlan.qos.ack | scalar; FT_UINT16 |
| feat_153 | data.len | data.len | scalar; FT_INT32 |

## What has and has not been demonstrated

- Demonstrated: exact 75 artifact indices resolved against the released publisher schema; runtime type/version gating; every conversion and retired-bit rule has contract tests; real TShark reads constructed little/big-endian PCAP and PCAPNG and produces checked values for beacon, association, ADDBA, data and block ACK files; actual model inference consumes those values.
- These constructed file fixtures are never transmitted, are not independent captured traffic and are not known attacks. They do not prove wire-level parity for every possible frame variant or model accuracy.
- Pending: a user-supplied independently captured PCAP paired with trusted AWID extraction, including fields not exercised on wire by these small fixtures. Compare values after the same float32 conversion before claiming empirical 75-feature parity.
- Pending: independently labeled traffic for accuracy/precision/recall/F1 and false alarms. Input labels alone do not establish independence. No new detection accuracy is claimed.
- Pending in later phases: real adapter/driver/monitor-mode and authorized live capture. Npcap is unnecessary for offline TShark file reading. No packets were collected and no driver was installed in Phase 2.
