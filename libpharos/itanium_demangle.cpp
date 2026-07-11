// Copyright 2026 Carnegie Mellon University.  See LICENSE file for terms.
//
// Itanium C++ ABI demangling for the ELF/System V object recovery path.  Rather than
// reimplement an Itanium demangler, we reuse libstdc++'s abi::__cxa_demangle (always
// available, since Pharos links libstdc++).  It handles both bare type_info names
// ("8Triangle" -> "Triangle", "N3foo3barE" -> "foo::bar") and full "_Z..." symbols.

#include "demangle.hpp"

#include <cxxabi.h>
#include <cstdlib>

namespace demangle {

std::string itanium_demangle(std::string const & mangled)
{
  if (mangled.empty()) return mangled;
  int status = -1;
  char * demangled = abi::__cxa_demangle(mangled.c_str(), nullptr, nullptr, &status);
  std::string result = (status == 0 && demangled) ? std::string(demangled) : mangled;
  if (demangled) std::free(demangled);
  return result;
}

} // namespace demangle
