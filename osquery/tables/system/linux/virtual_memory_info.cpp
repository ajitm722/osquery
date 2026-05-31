/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>

#include <osquery/core/core.h>
#include <osquery/core/tables.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/utils/conversions/split.h>
#include <osquery/utils/conversions/tryto.h>

namespace osquery::tables {

const std::string kVmstatPath{"/proc/vmstat"};

constexpr int kDecimalBase{10};

QueryData genVirtualMemoryInfo(QueryContext& context) {
  QueryData results;
  std::string vmstat_content;

  if (!readFile(kVmstatPath, vmstat_content).ok()) {
    return results;
  }

  std::unordered_map<std::string, int64_t> metrics;

  // tryTo<T> attempts to parse a string into an integer type T.
  // It returns an Expected<T> — use .isValue() to check success
  // and .get() to unwrap the result. A missing key defaults to 0.
  for (const auto& line : split(vmstat_content, "\n")) {
    auto const pos{line.find(' ')};
    if (pos == std::string::npos) {
      continue;
    }

    std::string key{line.substr(0, pos)};
    auto const value_exp{
        tryTo<int64_t>(line.substr(pos + 1), kDecimalBase)};

    if (value_exp.isValue()) {
      metrics[std::move(key)] = value_exp.get();
    }
  }

  Row r;
  r["free"] = BIGINT(metrics["nr_free_pages"]);
  r["active"] = BIGINT(metrics["nr_active_anon"] + metrics["nr_active_file"]);
  r["inactive"] =
      BIGINT(metrics["nr_inactive_anon"] + metrics["nr_inactive_file"]);
  r["wired"] = BIGINT(metrics["nr_mlock"]);
  r["faults"] = BIGINT(metrics["pgfault"]);
  r["major_faults"] = BIGINT(metrics["pgmajfault"]);
  r["page_ins"] = BIGINT(metrics["pgpgin"]);
  r["page_outs"] = BIGINT(metrics["pgpgout"]);
  r["swap_ins"] = BIGINT(metrics["pswpin"]);
  r["swap_outs"] = BIGINT(metrics["pswpout"]);
  r["dirty"] = BIGINT(metrics["nr_dirty"]);
  r["writeback"] = BIGINT(metrics["nr_writeback"]);
  r["anon_pages"] = BIGINT(metrics["nr_anon_pages"]);
  r["mapped"] = BIGINT(metrics["nr_mapped"]);
  r["file_pages"] = BIGINT(metrics["nr_file_pages"]);
  r["slab"] =
      BIGINT(metrics["nr_slab_reclaimable"] + metrics["nr_slab_unreclaimable"]);
  r["swap_cached"] = BIGINT(metrics["nr_swapcached"]);
  r["page_tables"] = BIGINT(metrics["nr_page_table_pages"]);
  r["unevictable"] = BIGINT(metrics["nr_unevictable"]);

  results.emplace_back(std::move(r));
  return results;
}

} // namespace osquery::tables
