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


from concurrent import futures
import logging
import json
import asyncio
import time

import grpc
import ce_pb2
import ce_pb2_grpc

logger = logging.getLogger(__name__)

class CeService:
   
    def SendInfo(self, request, context):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        logger.info("Info: %s" % request.info)
        return ce_pb2.Response(status=0, content="")
    
    def QueryInfo(self, request, context):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        logger.info("Params: %s" % request.params)
        return ce_pb2.Response(status=0, content="")

def serve():
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=10))
    ce_pb2_grpc.add_CeServiceServicer_to_server(CeService(), server)
    server.add_insecure_port('[::]:50051')
    server.start()
    server.wait_for_termination()
