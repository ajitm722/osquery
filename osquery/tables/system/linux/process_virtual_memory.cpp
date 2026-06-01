/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <cstdint>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>

#include <osquery/core/core.h>
#include <osquery/core/tables.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/utils/conversions/split.h>
#include <osquery/utils/conversions/tryto.h>

namespace osquery::tables {

namespace {

const std::string kProcPath{"/proc/"};
const std::string kStatusSuffix{"/status"};
const std::string kPidConstraint{"pid"};

// /proc/<pid>/status memory lines all begin with "Vm" (VmPeak, VmRSS, etc.)
constexpr char kVmPrefixFirst{'V'};
constexpr char kVmPrefixSecond{'m'};
constexpr size_t kVmLineMinLength{6};
constexpr int64_t kKbToBytes{1024};
constexpr int kDecimalBase{10};

void genProcessVirtualMemoryRow(const std::string& pid, QueryData& results) {
  std::string path{kProcPath + pid + kStatusSuffix};

  std::string content;
  if (!readFile(path, content).ok()) {
    return;
  }

  std::unordered_map<std::string, int64_t> vm;

  // tryTo<T> returns an Expected<T> from a string parse.
  // Use .isValue() to check success and .get() to extract the integer.
  for (const auto& line : split(content, "\n")) {
    if (line.size() < kVmLineMinLength || line[0] != kVmPrefixFirst ||
        line[1] != kVmPrefixSecond) {
      continue;
    }

    auto const tab_pos{line.find('\t')};
    if (tab_pos == std::string::npos) {
      continue;
    }

    auto const colon_pos{line.find(':')};
    if (colon_pos == std::string::npos) {
      continue;
    }

    std::string key{line.substr(0, colon_pos)};
    auto const value_exp{
        tryTo<int64_t>(line.substr(tab_pos + 1), kDecimalBase)};
    if (!value_exp.isValue()) {
      continue;
    }

    vm[std::move(key)] = value_exp.get() * kKbToBytes;
  }

  Row r;
  r["pid"] = pid;
  r["vm_peak"] = BIGINT(vm["VmPeak"]);
  r["vm_size"] = BIGINT(vm["VmSize"]);
  r["vm_lock"] = BIGINT(vm["VmLck"]);
  r["vm_pin"] = BIGINT(vm["VmPin"]);
  r["vm_hwm"] = BIGINT(vm["VmHWM"]);
  r["vm_rss"] = BIGINT(vm["VmRSS"]);
  r["vm_data"] = BIGINT(vm["VmData"]);
  r["vm_stack"] = BIGINT(vm["VmStk"]);
  r["vm_exe"] = BIGINT(vm["VmExe"]);
  r["vm_lib"] = BIGINT(vm["VmLib"]);
  r["vm_pte"] = BIGINT(vm["VmPTE"]);
  r["vm_swap"] = BIGINT(vm["VmSwap"]);

  results.push_back(std::move(r));
}

} // namespace

QueryData genProcessVirtualMemory(QueryContext& context) {
  QueryData results;
  std::set<std::string> pidlist;

  // If the user provides `WHERE pid = X`, only query PIDs that match
  // and have a valid /proc/<pid> directory.
  if (context.constraints.count(kPidConstraint) > 0 &&
      context.constraints.at(kPidConstraint).exists(EQUALS)) {
    for (const auto& pid :
         context.constraints.at(kPidConstraint).getAll(EQUALS)) {
      if (isDirectory(kProcPath + pid)) {
        pidlist.insert(pid);
      }
    }
  } else {
    // No PID constraint: enumerate all running processes.
    procProcesses(pidlist);
  }

  // Iterate the collected PID list and build one row per process.
  for (const auto& pid : pidlist) {
    genProcessVirtualMemoryRow(pid, results);
  }

  return results;
}

} // namespace osquery::tables
