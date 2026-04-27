# Copyright (C) 2024 Intel Corporation
#
# This file is part of Intel SGRA.
#
# Intel SGRA is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# Intel SGRA is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with Intel SGRA.  If not, see <https://www.gnu.org/licenses/>.
#
# SPDX-License-Identifier: LGPL-3.0-or-later
from distutils.core import setup, Extension

verify_dcap_quote_module = Extension('_verify_dcap_quote',
                           sources=['verify_dcap_quote_wrap.cxx', 'verify_dcap_quote.cpp', 'base64.cpp', 'hex_string.cpp'],
                           libraries=['sgx_dcap_quoteverify', 'jansson']
                           )

setup(name='verify_dcap_quote',
      version='0.1',
      author="SWIG Docs",
      description="""Simple swig verify_dcap_quote from docs""",
      ext_modules=[verify_dcap_quote_module],
      py_modules=["verify_dcap_quote"],
      )
