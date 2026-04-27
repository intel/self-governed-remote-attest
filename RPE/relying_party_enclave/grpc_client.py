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
import rpe_pb2
import rpe_pb2_grpc

logger = logging.getLogger(__name__)

def sendRPEVerificationInfo(address, rpeVerificationInfo):
    if address is None:
        return False
    with grpc.insecure_channel(address) as channel:
        stub = rpe_pb2_grpc.RpeServiceStub(channel)
        response = stub.SendRPEVerificationInfo(rpe_pb2.RPEVerificationInfo(rpeVerificationInfo=rpeVerificationInfo))
        if response.status != 0:
            logger.error("Fail to send rpe verification info: %s", response.content)
            return False
        return True

def queryRPEs(address, requiredRPENumber):
    if address is None:
        return False, None
    with grpc.insecure_channel(address) as channel:
        stub = rpe_pb2_grpc.RpeServiceStub(channel)
        response = stub.QueryRPEs(rpe_pb2.RequiredRPENumber(requiredRPENumber=requiredRPENumber))
        if response.status != 0:
            logger.error("Fail to query rpes: %s", response.content)
            return False, None
        return True, response.content

def sendQuote(address, rpeId, base64EncodedQuote):
    if address is None:
        return False
    with grpc.insecure_channel(address) as channel:
        stub = rpe_pb2_grpc.RpeServiceStub(channel)
        response = stub.SendQuote(rpe_pb2.RpeIdAndQuote(
            rpeId=rpeId,
            base64EncodedQuote=base64EncodedQuote))
        if response.status != 0:
            logger.error("Fail to send Quote: %s", response.content)
            return False
        return True
    
def queryQuote(address, rpeId):
    with grpc.insecure_channel(address) as channel:
        stub = rpe_pb2_grpc.RpeServiceStub(channel)
        response = stub.QueryQuote(rpe_pb2.RpeId(rpeId=rpeId))
        if response.status != 0:
            logger.error("Fail to query Quote: %s", response.content)
            return False, None
        return True, response.content
    
def queryQuoteByIds(address, rpeIds):
    with grpc.insecure_channel(address) as channel:
        stub = rpe_pb2_grpc.RpeServiceStub(channel)
        response = stub.QueryQuoteByIds(rpe_pb2.RpeIds(rpeIds=rpeIds))
        if response.status != 0:
            logger.error("Fail to query Quotes: %s", response.content)
            return False, None
        return True, response.content
    
def sendVerificationResult(address, rpeId, verificationResult):
    if address is None:
        return False
    with grpc.insecure_channel(address) as channel:
        stub = rpe_pb2_grpc.RpeServiceStub(channel)
        response = stub.SendVerificationResult(rpe_pb2.VerificationResult(
            rpeId=rpeId,
            verificationResult=verificationResult))
        if response.status != 0:
            logger.error("Fail to send Verification result: %s", response.content)
            return False
        return True
    
def queryVerificationFinalResult(address, rpeIds):
    if address is None:
        return False, None
    with grpc.insecure_channel(address) as channel:
        stub = rpe_pb2_grpc.RpeServiceStub(channel)
        response = stub.QueryVerificationFinalResult(rpe_pb2.RpeIds(rpeIds=rpeIds))
        if response.status != 0:
            logger.error("Fail to query verificationFinalResult: %s", response.content)
            return False, None
        return True, response.content
    
def sendCEsInfo(address, cesInfo):
    if address is None:
        return False
    with grpc.insecure_channel(address) as channel:
        stub = rpe_pb2_grpc.RpeServiceStub(channel)
        response = stub.SendCEsInfo(rpe_pb2.CEsInfo(
            cesInfo=cesInfo))
        if response.status != 0:
            logger.error("Fail to send CEs info: %s", response.content)
            return False
        return True
    
def queryCEsInfo(address, jobIds):
    if address is None:
        return False, None
    with grpc.insecure_channel(address) as channel:
        stub = rpe_pb2_grpc.RpeServiceStub(channel)
        response = stub.QueryCEsInfo(rpe_pb2.JobIds(jobIds=jobIds))
        if response.status != 0:
            logger.error("Fail to query CEs' info: %s", response.content)
            return False, None
        return True, response.content