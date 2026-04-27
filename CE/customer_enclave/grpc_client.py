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

from __future__ import print_function

import grpc
import logging
import ce_pb2
import ce_pb2_grpc

logger = logging.getLogger(__name__)

def sendInfo(address, info):
    with grpc.insecure_channel(address) as channel:
        stub = ce_pb2_grpc.CeServiceStub(channel)
        response = stub.SendInfo(ce_pb2.Info(info=info))
        if response.status != 0:
            logger.error("Fail to send info: %s", response.content)
            return False
        return True

def queryInfo(address, params):
    with grpc.insecure_channel(address) as channel:
        stub = ce_pb2_grpc.CeServiceStub(channel)
        response = stub.QueryInfo(ce_pb2.Params(params=params))
        if response.status != 0:
            logger.error("Fail to query info: %s", response.content)
            return False, None
        return True, response.content