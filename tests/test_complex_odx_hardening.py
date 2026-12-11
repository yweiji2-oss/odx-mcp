"""净室合成多层级复杂 PDX 单元测试：验证继承冲突降级、跨层 SNREF 对齐与复杂 DOP 提取。"""

from __future__ import annotations

import time
import zipfile
from pathlib import Path

import odxtools.exceptions
import pytest

from odx_mcp.auditor import lint_odx_database
from odx_mcp.extractor import (
    clear_database_cache,
    decode_uds_payload,
    export_whitelist,
    get_service_contract,
    load_database,
    load_database_diagnostics,
    search_services_and_dids,
)

_INDEX_XML = """<?xml version="1.0" encoding="UTF-8"?>
<CATALOG xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" F-DTD-VERSION="ODX-2.2.0">
  <SHORT-NAME>ComplexDemo</SHORT-NAME>
  <ABLOCKS>
    <ABLOCK UPD="UNCHANGED">
      <SHORT-NAME>diagnostic_data</SHORT-NAME>
      <FILES>
        <FILE CREATION-DATE="2026-12-11T00:00:00" MIME-TYPE="application/x-asam.odx.odx-d">ComplexDemo.odx-d</FILE>
      </FILES>
    </ABLOCK>
  </ABLOCKS>
</CATALOG>
"""

_COMPLEX_ODX_D = """<?xml version="1.0" encoding="UTF-8"?>
<ODX MODEL-VERSION="2.2.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <DIAG-LAYER-CONTAINER ID="DLC_ComplexDemo">
    <SHORT-NAME>ComplexDemo</SHORT-NAME>
    <FUNCTIONAL-GROUPS>
      <FUNCTIONAL-GROUP ID="FG_CAN">
        <SHORT-NAME>FG_CAN</SHORT-NAME>
        <DIAG-COMMS>
          <SINGLE-ECU-JOB ID="FG_CAN.Job.FlashPrep">
            <SHORT-NAME>FlashPrepJob</SHORT-NAME>
            <PROG-CODES>
              <PROG-CODE>
                <CODE-FILE>can_job.jar</CODE-FILE>
                <SYNTAX>JAR</SYNTAX>
                <REVISION>1.0</REVISION>
              </PROG-CODE>
            </PROG-CODES>
          </SINGLE-ECU-JOB>
        </DIAG-COMMS>
      </FUNCTIONAL-GROUP>
      <FUNCTIONAL-GROUP ID="FG_DoIP">
        <SHORT-NAME>FG_DoIP</SHORT-NAME>
        <DIAG-COMMS>
          <SINGLE-ECU-JOB ID="FG_DoIP.Job.FlashPrep">
            <SHORT-NAME>FlashPrepJob</SHORT-NAME>
            <PROG-CODES>
              <PROG-CODE>
                <CODE-FILE>doip_job.jar</CODE-FILE>
                <SYNTAX>JAR</SYNTAX>
                <REVISION>1.0</REVISION>
              </PROG-CODE>
            </PROG-CODES>
          </SINGLE-ECU-JOB>
        </DIAG-COMMS>
      </FUNCTIONAL-GROUP>
    </FUNCTIONAL-GROUPS>

    <ECU-SHARED-DATAS>
      <ECU-SHARED-DATA ID="SD_Dict">
        <SHORT-NAME>SD_Dict</SHORT-NAME>
        <DIAG-DATA-DICTIONARY-SPEC>
          <DATA-OBJECT-PROPS>
            <DATA-OBJECT-PROP ID="SD_Dict.DOP.U8">
              <SHORT-NAME>DOP_U8</SHORT-NAME>
              <COMPU-METHOD>
                <CATEGORY>IDENTICAL</CATEGORY>
              </COMPU-METHOD>
              <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                <BIT-LENGTH>8</BIT-LENGTH>
              </DIAG-CODED-TYPE>
              <PHYSICAL-TYPE BASE-DATA-TYPE="A_UINT32"/>
            </DATA-OBJECT-PROP>
          </DATA-OBJECT-PROPS>
        </DIAG-DATA-DICTIONARY-SPEC>
      </ECU-SHARED-DATA>

      <ECU-SHARED-DATA ID="SD_Common">
        <SHORT-NAME>SD_Common</SHORT-NAME>
        <DIAG-DATA-DICTIONARY-SPEC>
          <DTC-DOPS>
            <DTC-DOP ID="SD_Common.DTC.Dummy">
              <SHORT-NAME>ECU_DTC_DOP</SHORT-NAME>
              <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                <BIT-LENGTH>24</BIT-LENGTH>
              </DIAG-CODED-TYPE>
              <PHYSICAL-TYPE BASE-DATA-TYPE="A_UINT32"/>
              <COMPU-METHOD>
                <CATEGORY>IDENTICAL</CATEGORY>
              </COMPU-METHOD>
              <DTCS>
                <DTC ID="SD_Common.DTC.0">
                  <SHORT-NAME>DTC_DUMMY</SHORT-NAME>
                  <TROUBLE-CODE>1</TROUBLE-CODE>
                  <TEXT>Dummy Fault</TEXT>
                </DTC>
              </DTCS>
            </DTC-DOP>
          </DTC-DOPS>

          <DATA-OBJECT-PROPS>
            <DATA-OBJECT-PROP ID="SD_Common.DOP.U8">
              <SHORT-NAME>SD_U8</SHORT-NAME>
              <COMPU-METHOD><CATEGORY>IDENTICAL</CATEGORY></COMPU-METHOD>
              <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                <BIT-LENGTH>8</BIT-LENGTH>
              </DIAG-CODED-TYPE>
              <PHYSICAL-TYPE BASE-DATA-TYPE="A_UINT32"/>
            </DATA-OBJECT-PROP>

            <DATA-OBJECT-PROP ID="SD_Common.DOP.DIDKey">
              <SHORT-NAME>DOP_DID_KEY</SHORT-NAME>
              <COMPU-METHOD>
                <CATEGORY>TEXTTABLE</CATEGORY>
                <COMPU-INTERNAL-TO-PHYS>
                  <COMPU-SCALES>
                    <COMPU-SCALE>
                      <LOWER-LIMIT INTERVAL-TYPE="CLOSED">64769</LOWER-LIMIT>
                      <UPPER-LIMIT INTERVAL-TYPE="CLOSED">64769</UPPER-LIMIT>
                      <COMPU-CONST><VT>StatusBits_0xFD01</VT></COMPU-CONST>
                    </COMPU-SCALE>
                    <COMPU-SCALE>
                      <LOWER-LIMIT INTERVAL-TYPE="CLOSED">64770</LOWER-LIMIT>
                      <UPPER-LIMIT INTERVAL-TYPE="CLOSED">64770</UPPER-LIMIT>
                      <COMPU-CONST><VT>VarPayload_0xFD02</VT></COMPU-CONST>
                    </COMPU-SCALE>
                    <COMPU-SCALE>
                      <LOWER-LIMIT INTERVAL-TYPE="CLOSED">64771</LOWER-LIMIT>
                      <UPPER-LIMIT INTERVAL-TYPE="CLOSED">64771</UPPER-LIMIT>
                      <COMPU-CONST><VT>ScaleSensor_0xFD03</VT></COMPU-CONST>
                    </COMPU-SCALE>
                  </COMPU-SCALES>
                </COMPU-INTERNAL-TO-PHYS>
              </COMPU-METHOD>
              <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                <BIT-LENGTH>16</BIT-LENGTH>
              </DIAG-CODED-TYPE>
              <PHYSICAL-TYPE BASE-DATA-TYPE="A_UNICODE2STRING"/>
            </DATA-OBJECT-PROP>

            <DATA-OBJECT-PROP ID="SD_Common.DOP.RIDKey">
              <SHORT-NAME>DOP_RID_KEY</SHORT-NAME>
              <COMPU-METHOD>
                <CATEGORY>TEXTTABLE</CATEGORY>
                <COMPU-INTERNAL-TO-PHYS>
                  <COMPU-SCALES>
                    <COMPU-SCALE>
                      <LOWER-LIMIT INTERVAL-TYPE="CLOSED">61456</LOWER-LIMIT>
                      <UPPER-LIMIT INTERVAL-TYPE="CLOSED">61456</UPPER-LIMIT>
                      <COMPU-CONST><VT>EmptyInputRoutine_0xF010</VT></COMPU-CONST>
                    </COMPU-SCALE>
                  </COMPU-SCALES>
                </COMPU-INTERNAL-TO-PHYS>
              </COMPU-METHOD>
              <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                <BIT-LENGTH>16</BIT-LENGTH>
              </DIAG-CODED-TYPE>
              <PHYSICAL-TYPE BASE-DATA-TYPE="A_UNICODE2STRING"/>
            </DATA-OBJECT-PROP>

            <DATA-OBJECT-PROP ID="SD_Common.DOP.NRC">
              <SHORT-NAME>DOP_NRC_TEXT</SHORT-NAME>
              <COMPU-METHOD>
                <CATEGORY>TEXTTABLE</CATEGORY>
                <COMPU-INTERNAL-TO-PHYS>
                  <COMPU-SCALES>
                    <COMPU-SCALE>
                      <LOWER-LIMIT INTERVAL-TYPE="CLOSED">18</LOWER-LIMIT>
                      <UPPER-LIMIT INTERVAL-TYPE="CLOSED">18</UPPER-LIMIT>
                      <COMPU-CONST><VT>subFunctionNotSupported</VT></COMPU-CONST>
                    </COMPU-SCALE>
                    <COMPU-SCALE>
                      <LOWER-LIMIT INTERVAL-TYPE="CLOSED">34</LOWER-LIMIT>
                      <UPPER-LIMIT INTERVAL-TYPE="CLOSED">34</UPPER-LIMIT>
                      <COMPU-CONST><VT>conditionsNotCorrect</VT></COMPU-CONST>
                    </COMPU-SCALE>
                  </COMPU-SCALES>
                </COMPU-INTERNAL-TO-PHYS>
              </COMPU-METHOD>
              <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                <BIT-LENGTH>8</BIT-LENGTH>
              </DIAG-CODED-TYPE>
              <PHYSICAL-TYPE BASE-DATA-TYPE="A_UNICODE2STRING"/>
            </DATA-OBJECT-PROP>

            <DATA-OBJECT-PROP ID="SD_Common.DOP.FixedVin">
              <SHORT-NAME>DOP_FIXED_VIN</SHORT-NAME>
              <COMPU-METHOD><CATEGORY>IDENTICAL</CATEGORY></COMPU-METHOD>
              <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_ASCIISTRING">
                <BIT-LENGTH>136</BIT-LENGTH>
              </DIAG-CODED-TYPE>
              <PHYSICAL-TYPE BASE-DATA-TYPE="A_ASCIISTRING"/>
            </DATA-OBJECT-PROP>

            <DATA-OBJECT-PROP ID="SD_Common.DOP.MuxKey">
              <SHORT-NAME>DOP_MUX_KEY</SHORT-NAME>
              <COMPU-METHOD><CATEGORY>IDENTICAL</CATEGORY></COMPU-METHOD>
              <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                <BIT-LENGTH>8</BIT-LENGTH>
              </DIAG-CODED-TYPE>
              <PHYSICAL-TYPE BASE-DATA-TYPE="A_UINT32"/>
            </DATA-OBJECT-PROP>

            <DATA-OBJECT-PROP ID="SD_Common.DOP.RoutineRes">
              <SHORT-NAME>DOP_ROUTINE_RES</SHORT-NAME>
              <COMPU-METHOD>
                <CATEGORY>TEXTTABLE</CATEGORY>
                <COMPU-INTERNAL-TO-PHYS>
                  <COMPU-SCALES>
                    <COMPU-SCALE>
                      <LOWER-LIMIT INTERVAL-TYPE="CLOSED">0</LOWER-LIMIT>
                      <UPPER-LIMIT INTERVAL-TYPE="CLOSED">0</UPPER-LIMIT>
                      <COMPU-CONST><VT>PASSED</VT></COMPU-CONST>
                    </COMPU-SCALE>
                    <COMPU-SCALE>
                      <LOWER-LIMIT INTERVAL-TYPE="CLOSED">1</LOWER-LIMIT>
                      <UPPER-LIMIT INTERVAL-TYPE="CLOSED">1</UPPER-LIMIT>
                      <COMPU-CONST><VT>FAILED</VT></COMPU-CONST>
                    </COMPU-SCALE>
                  </COMPU-SCALES>
                </COMPU-INTERNAL-TO-PHYS>
              </COMPU-METHOD>
              <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                <BIT-LENGTH>8</BIT-LENGTH>
              </DIAG-CODED-TYPE>
              <PHYSICAL-TYPE BASE-DATA-TYPE="A_UNICODE2STRING"/>
            </DATA-OBJECT-PROP>
          </DATA-OBJECT-PROPS>

          <STRUCTURES>
            <STRUCTURE ID="SD_Common.ST.DtcAsr">
              <SHORT-NAME>ST_DTC_ASR</SHORT-NAME>
              <PARAMS>
                <PARAM xsi:type="VALUE" SEMANTIC="DATA">
                  <SHORT-NAME>DTC</SHORT-NAME>
                  <BYTE-POSITION>0</BYTE-POSITION>
                  <DOP-SNREF SHORT-NAME="ECU_DTC_DOP"/>
                </PARAM>
                <PARAM xsi:type="VALUE" SEMANTIC="DATA">
                  <SHORT-NAME>StatusByte</SHORT-NAME>
                  <BYTE-POSITION>3</BYTE-POSITION>
                  <DOP-REF ID-REF="SD_Common.DOP.U8"/>
                </PARAM>
              </PARAMS>
            </STRUCTURE>
            <STRUCTURE ID="SD_Common.ST.MuxCase1">
              <SHORT-NAME>ST_MUX_CASE1</SHORT-NAME>
              <PARAMS>
                <PARAM xsi:type="VALUE">
                  <SHORT-NAME>CaseOneVal</SHORT-NAME>
                  <BYTE-POSITION>0</BYTE-POSITION>
                  <DOP-REF ID-REF="SD_Common.DOP.U8"/>
                </PARAM>
              </PARAMS>
            </STRUCTURE>
            <STRUCTURE ID="SD_Common.ST.MuxCaseDefault">
              <SHORT-NAME>ST_MUX_DEFAULT</SHORT-NAME>
              <PARAMS>
                <PARAM xsi:type="VALUE">
                  <SHORT-NAME>DefaultVal</SHORT-NAME>
                  <BYTE-POSITION>0</BYTE-POSITION>
                  <DOP-REF ID-REF="SD_Common.DOP.U8"/>
                </PARAM>
              </PARAMS>
            </STRUCTURE>
            <STRUCTURE ID="SD_Common.ST.RoutinePos">
              <SHORT-NAME>ST_ROUTINE_POS</SHORT-NAME>
              <PARAMS>
                <PARAM xsi:type="VALUE">
                  <SHORT-NAME>routineResult</SHORT-NAME>
                  <BYTE-POSITION>0</BYTE-POSITION>
                  <DOP-REF ID-REF="SD_Common.DOP.RoutineRes"/>
                </PARAM>
              </PARAMS>
            </STRUCTURE>
          </STRUCTURES>

          <END-OF-PDU-FIELDS>
            <END-OF-PDU-FIELD ID="SD_Common.EOP.DtcList">
              <SHORT-NAME>EOP_DTC_LIST</SHORT-NAME>
              <BASIC-STRUCTURE-REF ID-REF="SD_Common.ST.DtcAsr"/>
              <MAX-NUMBER-OF-ITEMS>10</MAX-NUMBER-OF-ITEMS>
              <MIN-NUMBER-OF-ITEMS>1</MIN-NUMBER-OF-ITEMS>
            </END-OF-PDU-FIELD>
          </END-OF-PDU-FIELDS>

          <ENV-DATA-DESCS>
            <ENV-DATA-DESC ID="SD_Common.EDD.Snapshot">
              <SHORT-NAME>EDD_SNAPSHOT</SHORT-NAME>
              <PARAM-SNREF SHORT-NAME="DTCMask"/>
              <ENV-DATA-REFS>
                <ENV-DATA-REF ID-REF="SD_Common.ENV.Snap1"/>
              </ENV-DATA-REFS>
            </ENV-DATA-DESC>
          </ENV-DATA-DESCS>

          <ENV-DATAS>
            <ENV-DATA ID="SD_Common.ENV.Snap1">
              <SHORT-NAME>ENV_SNAP1</SHORT-NAME>
              <DTC-VALUES>
                <DTC-VALUE>1193046</DTC-VALUE>
              </DTC-VALUES>
              <PARAMS>
                <PARAM xsi:type="VALUE">
                  <SHORT-NAME>SnapCounter</SHORT-NAME>
                  <BYTE-POSITION>0</BYTE-POSITION>
                  <DOP-REF ID-REF="SD_Common.DOP.U8"/>
                </PARAM>
              </PARAMS>
            </ENV-DATA>
          </ENV-DATAS>

          <MUXS>
            <MUX ID="SD_Common.MUX.Demo">
              <SHORT-NAME>MUX_DEMO</SHORT-NAME>
              <BYTE-POSITION>0</BYTE-POSITION>
              <SWITCH-KEY>
                <BYTE-POSITION>0</BYTE-POSITION>
                <DATA-OBJECT-PROP-REF ID-REF="SD_Common.DOP.MuxKey"/>
              </SWITCH-KEY>
              <DEFAULT-CASE>
                <SHORT-NAME>MuxDefault</SHORT-NAME>
                <STRUCTURE-REF ID-REF="SD_Common.ST.MuxCaseDefault"/>
              </DEFAULT-CASE>
              <CASES>
                <CASE>
                  <SHORT-NAME>MuxCaseOne</SHORT-NAME>
                  <STRUCTURE-REF ID-REF="SD_Common.ST.MuxCase1"/>
                  <LOWER-LIMIT INTERVAL-TYPE="CLOSED">1</LOWER-LIMIT>
                  <UPPER-LIMIT INTERVAL-TYPE="CLOSED">1</UPPER-LIMIT>
                </CASE>
              </CASES>
            </MUX>
          </MUXS>

          <TABLES>
            <TABLE ID="SD_Common.TBL.DummyDID">
              <SHORT-NAME>ECU_DID_TABLE</SHORT-NAME>
              <KEY-DOP-REF ID-REF="SD_Common.DOP.DIDKey"/>
              <TABLE-ROW ID="SD_Common.TBL.DummyDID.Row0">
                <SHORT-NAME>DUMMY_ROW</SHORT-NAME>
                <KEY>DUMMY_ROW</KEY>
              </TABLE-ROW>
            </TABLE>
            <TABLE ID="SD_Common.TBL.DummyRIDReq">
              <SHORT-NAME>ECU_RID_REQ_TABLE</SHORT-NAME>
              <KEY-DOP-REF ID-REF="SD_Common.DOP.RIDKey"/>
              <TABLE-ROW ID="SD_Common.TBL.DummyRIDReq.Row0">
                <SHORT-NAME>DUMMY_RID</SHORT-NAME>
                <KEY>DUMMY_RID</KEY>
              </TABLE-ROW>
            </TABLE>
            <TABLE ID="SD_Common.TBL.DummyRIDResp">
              <SHORT-NAME>ECU_RID_RESP_TABLE</SHORT-NAME>
              <KEY-DOP-REF ID-REF="SD_Common.DOP.RIDKey"/>
              <TABLE-ROW ID="SD_Common.TBL.DummyRIDResp.Row0">
                <SHORT-NAME>DUMMY_RID</SHORT-NAME>
                <KEY>DUMMY_RID</KEY>
              </TABLE-ROW>
            </TABLE>
          </TABLES>
        </DIAG-DATA-DICTIONARY-SPEC>

        <DIAG-COMMS>
          <DIAG-SERVICE ID="SD_Common.SVC.ReadDidByTable" SEMANTIC="CURRENTDATA">
            <SHORT-NAME>ReadDidByTable</SHORT-NAME>
            <REQUEST-REF ID-REF="SD_Common.RQ.ReadDidByTable"/>
            <POS-RESPONSE-REFS>
              <POS-RESPONSE-REF ID-REF="SD_Common.PR.ReadDidByTable"/>
            </POS-RESPONSE-REFS>
            <NEG-RESPONSE-REFS>
              <NEG-RESPONSE-REF ID-REF="SD_Common.NR.Rdbi"/>
            </NEG-RESPONSE-REFS>
          </DIAG-SERVICE>

          <DIAG-SERVICE ID="SD_Common.SVC.ReadFixedVin" SEMANTIC="IDENTIFICATION">
            <SHORT-NAME>ReadDataByIdent_Fixed</SHORT-NAME>
            <REQUEST-REF ID-REF="SD_Common.RQ.ReadFixedVin"/>
            <POS-RESPONSE-REFS>
              <POS-RESPONSE-REF ID-REF="SD_Common.PR.ReadFixedVin"/>
            </POS-RESPONSE-REFS>
            <NEG-RESPONSE-REFS>
              <NEG-RESPONSE-REF ID-REF="SD_Common.NR.Rdbi"/>
            </NEG-RESPONSE-REFS>
          </DIAG-SERVICE>

          <DIAG-SERVICE ID="SD_Common.SVC.ReadDtcByMask" SEMANTIC="FAULTMEMORY">
            <SHORT-NAME>ReadDtcByMask</SHORT-NAME>
            <REQUEST-REF ID-REF="SD_Common.RQ.ReadDtcByMask"/>
            <POS-RESPONSE-REFS>
              <POS-RESPONSE-REF ID-REF="SD_Common.PR.ReadDtcByMask"/>
            </POS-RESPONSE-REFS>
          </DIAG-SERVICE>

          <DIAG-SERVICE ID="SD_Common.SVC.ReadMuxParam" SEMANTIC="IO">
            <SHORT-NAME>ReadMuxParam</SHORT-NAME>
            <REQUEST-REF ID-REF="SD_Common.RQ.ReadMuxParam"/>
            <POS-RESPONSE-REFS>
              <POS-RESPONSE-REF ID-REF="SD_Common.PR.ReadMuxParam"/>
            </POS-RESPONSE-REFS>
          </DIAG-SERVICE>

          <DIAG-SERVICE ID="SD_Common.SVC.RoutineTrigger" SEMANTIC="ROUTINE">
            <SHORT-NAME>RoutineTrigger</SHORT-NAME>
            <REQUEST-REF ID-REF="SD_Common.RQ.RoutineTrigger"/>
            <POS-RESPONSE-REFS>
              <POS-RESPONSE-REF ID-REF="SD_Common.PR.RoutineTrigger"/>
            </POS-RESPONSE-REFS>
            <NEG-RESPONSE-REFS>
              <NEG-RESPONSE-REF ID-REF="SD_Common.NR.Routine"/>
            </NEG-RESPONSE-REFS>
          </DIAG-SERVICE>
        </DIAG-COMMS>

        <REQUESTS>
          <REQUEST ID="SD_Common.RQ.ReadDidByTable">
            <SHORT-NAME>RQ_ReadDidByTable</SHORT-NAME>
            <PARAMS>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SERVICE-ID">
                <SHORT-NAME>SID</SHORT-NAME>
                <BYTE-POSITION>0</BYTE-POSITION>
                <CODED-VALUE>34</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="TABLE-KEY" ID="SD_Common.RQ.ReadDidByTable.DID" SEMANTIC="ID">
                <SHORT-NAME>DID</SHORT-NAME>
                <BYTE-POSITION>1</BYTE-POSITION>
                <TABLE-SNREF SHORT-NAME="ECU_DID_TABLE"/>
              </PARAM>
            </PARAMS>
          </REQUEST>

          <REQUEST ID="SD_Common.RQ.ReadFixedVin">
            <SHORT-NAME>RQ_ReadFixedVin</SHORT-NAME>
            <PARAMS>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SERVICE-ID">
                <SHORT-NAME>SID</SHORT-NAME>
                <BYTE-POSITION>0</BYTE-POSITION>
                <CODED-VALUE>34</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="ID">
                <SHORT-NAME>DID_VIN</SHORT-NAME>
                <BYTE-POSITION>1</BYTE-POSITION>
                <CODED-VALUE>61840</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>16</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
            </PARAMS>
          </REQUEST>

          <REQUEST ID="SD_Common.RQ.ReadDtcByMask">
            <SHORT-NAME>RQ_ReadDtcByMask</SHORT-NAME>
            <PARAMS>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SERVICE-ID">
                <SHORT-NAME>SID</SHORT-NAME>
                <BYTE-POSITION>0</BYTE-POSITION>
                <CODED-VALUE>25</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SUBFUNCTION">
                <SHORT-NAME>SubFunc</SHORT-NAME>
                <BYTE-POSITION>1</BYTE-POSITION>
                <CODED-VALUE>2</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="VALUE">
                <SHORT-NAME>DTCMask</SHORT-NAME>
                <BYTE-POSITION>2</BYTE-POSITION>
                <DOP-REF ID-REF="SD_Common.DOP.U8"/>
              </PARAM>
            </PARAMS>
          </REQUEST>

          <REQUEST ID="SD_Common.RQ.ReadMuxParam">
            <SHORT-NAME>RQ_ReadMuxParam</SHORT-NAME>
            <PARAMS>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SERVICE-ID">
                <SHORT-NAME>SID</SHORT-NAME>
                <BYTE-POSITION>0</BYTE-POSITION>
                <CODED-VALUE>47</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
            </PARAMS>
          </REQUEST>

          <REQUEST ID="SD_Common.RQ.RoutineTrigger">
            <SHORT-NAME>RQ_RoutineTrigger</SHORT-NAME>
            <PARAMS>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SERVICE-ID">
                <SHORT-NAME>SID</SHORT-NAME>
                <BYTE-POSITION>0</BYTE-POSITION>
                <CODED-VALUE>49</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SUBFUNCTION">
                <SHORT-NAME>RCT</SHORT-NAME>
                <BYTE-POSITION>1</BYTE-POSITION>
                <CODED-VALUE>1</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="TABLE-KEY" ID="SD_Common.RQ.RoutineTrigger.RI">
                <SHORT-NAME>RI</SHORT-NAME>
                <BYTE-POSITION>2</BYTE-POSITION>
                <TABLE-SNREF SHORT-NAME="ECU_RID_REQ_TABLE"/>
              </PARAM>
              <PARAM xsi:type="TABLE-STRUCT">
                <SHORT-NAME>RCOR</SHORT-NAME>
                <BYTE-POSITION>4</BYTE-POSITION>
                <TABLE-KEY-SNREF SHORT-NAME="RI"/>
              </PARAM>
            </PARAMS>
          </REQUEST>
        </REQUESTS>

        <POS-RESPONSES>
          <POS-RESPONSE ID="SD_Common.PR.ReadDidByTable">
            <SHORT-NAME>PR_ReadDidByTable</SHORT-NAME>
            <PARAMS>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SERVICE-ID">
                <SHORT-NAME>SID</SHORT-NAME>
                <BYTE-POSITION>0</BYTE-POSITION>
                <CODED-VALUE>98</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="TABLE-KEY" ID="SD_Common.PR.ReadDidByTable.DID">
                <SHORT-NAME>DID</SHORT-NAME>
                <BYTE-POSITION>1</BYTE-POSITION>
                <TABLE-SNREF SHORT-NAME="ECU_DID_TABLE"/>
              </PARAM>
              <PARAM xsi:type="TABLE-STRUCT">
                <SHORT-NAME>DA</SHORT-NAME>
                <BYTE-POSITION>3</BYTE-POSITION>
                <TABLE-KEY-SNREF SHORT-NAME="DID"/>
              </PARAM>
            </PARAMS>
          </POS-RESPONSE>

          <POS-RESPONSE ID="SD_Common.PR.ReadFixedVin">
            <SHORT-NAME>PR_ReadFixedVin</SHORT-NAME>
            <PARAMS>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SERVICE-ID">
                <SHORT-NAME>SID</SHORT-NAME>
                <BYTE-POSITION>0</BYTE-POSITION>
                <CODED-VALUE>98</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="MATCHING-REQUEST-PARAM">
                <SHORT-NAME>DID_Echo</SHORT-NAME>
                <BYTE-POSITION>1</BYTE-POSITION>
                <REQUEST-BYTE-POS>1</REQUEST-BYTE-POS>
                <BYTE-LENGTH>2</BYTE-LENGTH>
              </PARAM>
              <PARAM xsi:type="VALUE">
                <SHORT-NAME>VIN</SHORT-NAME>
                <BYTE-POSITION>3</BYTE-POSITION>
                <DOP-REF ID-REF="SD_Common.DOP.FixedVin"/>
              </PARAM>
            </PARAMS>
          </POS-RESPONSE>

          <POS-RESPONSE ID="SD_Common.PR.ReadDtcByMask">
            <SHORT-NAME>PR_ReadDtcByMask</SHORT-NAME>
            <PARAMS>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SERVICE-ID">
                <SHORT-NAME>SID</SHORT-NAME>
                <BYTE-POSITION>0</BYTE-POSITION>
                <CODED-VALUE>89</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SUBFUNCTION">
                <SHORT-NAME>SubFunc</SHORT-NAME>
                <BYTE-POSITION>1</BYTE-POSITION>
                <CODED-VALUE>2</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="VALUE">
                <SHORT-NAME>DTCList</SHORT-NAME>
                <BYTE-POSITION>2</BYTE-POSITION>
                <DOP-REF ID-REF="SD_Common.EOP.DtcList"/>
              </PARAM>
              <PARAM xsi:type="VALUE">
                <SHORT-NAME>SnapEnv</SHORT-NAME>
                <DOP-REF ID-REF="SD_Common.EDD.Snapshot"/>
              </PARAM>
            </PARAMS>
          </POS-RESPONSE>

          <POS-RESPONSE ID="SD_Common.PR.ReadMuxParam">
            <SHORT-NAME>PR_ReadMuxParam</SHORT-NAME>
            <PARAMS>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SERVICE-ID">
                <SHORT-NAME>SID</SHORT-NAME>
                <BYTE-POSITION>0</BYTE-POSITION>
                <CODED-VALUE>111</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="VALUE">
                <SHORT-NAME>MuxPayload</SHORT-NAME>
                <BYTE-POSITION>1</BYTE-POSITION>
                <DOP-REF ID-REF="SD_Common.MUX.Demo"/>
              </PARAM>
            </PARAMS>
          </POS-RESPONSE>

          <POS-RESPONSE ID="SD_Common.PR.RoutineTrigger">
            <SHORT-NAME>PR_RoutineTrigger</SHORT-NAME>
            <PARAMS>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SERVICE-ID">
                <SHORT-NAME>SID</SHORT-NAME>
                <BYTE-POSITION>0</BYTE-POSITION>
                <CODED-VALUE>113</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="MATCHING-REQUEST-PARAM">
                <SHORT-NAME>RCT</SHORT-NAME>
                <BYTE-POSITION>1</BYTE-POSITION>
                <REQUEST-BYTE-POS>1</REQUEST-BYTE-POS>
                <BYTE-LENGTH>1</BYTE-LENGTH>
              </PARAM>
              <PARAM xsi:type="TABLE-KEY" ID="SD_Common.PR.RoutineTrigger.RI">
                <SHORT-NAME>RI</SHORT-NAME>
                <BYTE-POSITION>2</BYTE-POSITION>
                <TABLE-SNREF SHORT-NAME="ECU_RID_RESP_TABLE"/>
              </PARAM>
              <PARAM xsi:type="TABLE-STRUCT">
                <SHORT-NAME>RSR</SHORT-NAME>
                <BYTE-POSITION>4</BYTE-POSITION>
                <TABLE-KEY-SNREF SHORT-NAME="RI"/>
              </PARAM>
            </PARAMS>
          </POS-RESPONSE>
        </POS-RESPONSES>

        <NEG-RESPONSES>
          <NEG-RESPONSE ID="SD_Common.NR.Rdbi">
            <SHORT-NAME>NR_RDBI</SHORT-NAME>
            <PARAMS>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SERVICE-ID">
                <SHORT-NAME>NRID</SHORT-NAME>
                <BYTE-POSITION>0</BYTE-POSITION>
                <CODED-VALUE>127</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="MATCHING-REQUEST-PARAM">
                <SHORT-NAME>SID</SHORT-NAME>
                <BYTE-POSITION>1</BYTE-POSITION>
                <REQUEST-BYTE-POS>0</REQUEST-BYTE-POS>
                <BYTE-LENGTH>1</BYTE-LENGTH>
              </PARAM>
              <PARAM xsi:type="VALUE">
                <SHORT-NAME>NRC</SHORT-NAME>
                <BYTE-POSITION>2</BYTE-POSITION>
                <DOP-REF ID-REF="SD_Common.DOP.NRC"/>
              </PARAM>
              <PARAM xsi:type="NRC-CONST">
                <SHORT-NAME>NRCC</SHORT-NAME>
                <BYTE-POSITION>2</BYTE-POSITION>
                <CODED-VALUES>
                  <CODED-VALUE>34</CODED-VALUE>
                </CODED-VALUES>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
            </PARAMS>
          </NEG-RESPONSE>

          <NEG-RESPONSE ID="SD_Common.NR.Routine">
            <SHORT-NAME>NR_ROUTINE</SHORT-NAME>
            <PARAMS>
              <PARAM xsi:type="CODED-CONST" SEMANTIC="SERVICE-ID">
                <SHORT-NAME>NRID</SHORT-NAME>
                <BYTE-POSITION>0</BYTE-POSITION>
                <CODED-VALUE>127</CODED-VALUE>
                <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                  <BIT-LENGTH>8</BIT-LENGTH>
                </DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="MATCHING-REQUEST-PARAM">
                <SHORT-NAME>SID</SHORT-NAME>
                <BYTE-POSITION>1</BYTE-POSITION>
                <REQUEST-BYTE-POS>0</REQUEST-BYTE-POS>
                <BYTE-LENGTH>1</BYTE-LENGTH>
              </PARAM>
              <PARAM xsi:type="VALUE">
                <SHORT-NAME>NRC</SHORT-NAME>
                <BYTE-POSITION>2</BYTE-POSITION>
                <DOP-REF ID-REF="SD_Common.DOP.NRC"/>
              </PARAM>
            </PARAMS>
          </NEG-RESPONSE>
        </NEG-RESPONSES>
      </ECU-SHARED-DATA>
    </ECU-SHARED-DATAS>

    <BASE-VARIANTS>
      <BASE-VARIANT ID="BV_Demo">
        <SHORT-NAME>BV_Demo</SHORT-NAME>
        <PARENT-REFS>
          <PARENT-REF xsi:type="FUNCTIONAL-GROUP-REF" ID-REF="FG_CAN"/>
          <PARENT-REF xsi:type="FUNCTIONAL-GROUP-REF" ID-REF="FG_DoIP"/>
          <PARENT-REF xsi:type="ECU-SHARED-DATA-REF" ID-REF="SD_Common"/>
        </PARENT-REFS>
      </BASE-VARIANT>
    </BASE-VARIANTS>

    <ECU-VARIANTS>
      <ECU-VARIANT ID="EV_Demo">
        <SHORT-NAME>EV_Demo</SHORT-NAME>
        <DIAG-DATA-DICTIONARY-SPEC>
          <DTC-DOPS>
            <DTC-DOP ID="EV_Demo.DTC.Real">
              <SHORT-NAME>ECU_DTC_DOP</SHORT-NAME>
              <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                <BIT-LENGTH>24</BIT-LENGTH>
              </DIAG-CODED-TYPE>
              <PHYSICAL-TYPE BASE-DATA-TYPE="A_UINT32"/>
              <COMPU-METHOD>
                <CATEGORY>IDENTICAL</CATEGORY>
              </COMPU-METHOD>
              <DTCS>
                <DTC ID="EV_Demo.DTC.1">
                  <SHORT-NAME>DTC_BUS_OFF</SHORT-NAME>
                  <TROUBLE-CODE>1193046</TROUBLE-CODE>
                  <TEXT>CAN Bus Off</TEXT>
                </DTC>
                <DTC ID="EV_Demo.DTC.2">
                  <SHORT-NAME>DTC_LOW_VOLT</SHORT-NAME>
                  <TROUBLE-CODE>6636321</TROUBLE-CODE>
                  <TEXT>System Voltage Low</TEXT>
                </DTC>
              </DTCS>
            </DTC-DOP>
          </DTC-DOPS>

          <DATA-OBJECT-PROPS>
            <DATA-OBJECT-PROP ID="EV_Demo.DOP.DoorState">
              <SHORT-NAME>DOP_DOOR_STATE</SHORT-NAME>
              <COMPU-METHOD>
                <CATEGORY>TEXTTABLE</CATEGORY>
                <COMPU-INTERNAL-TO-PHYS>
                  <COMPU-SCALES>
                    <COMPU-SCALE>
                      <LOWER-LIMIT INTERVAL-TYPE="CLOSED">0</LOWER-LIMIT>
                      <UPPER-LIMIT INTERVAL-TYPE="CLOSED">0</UPPER-LIMIT>
                      <COMPU-CONST><VT>LOCKED</VT></COMPU-CONST>
                    </COMPU-SCALE>
                    <COMPU-SCALE>
                      <LOWER-LIMIT INTERVAL-TYPE="CLOSED">1</LOWER-LIMIT>
                      <UPPER-LIMIT INTERVAL-TYPE="CLOSED">1</UPPER-LIMIT>
                      <COMPU-CONST><VT>UNLOCKED</VT></COMPU-CONST>
                    </COMPU-SCALE>
                  </COMPU-SCALES>
                </COMPU-INTERNAL-TO-PHYS>
              </COMPU-METHOD>
              <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                <BIT-LENGTH>4</BIT-LENGTH>
              </DIAG-CODED-TYPE>
              <PHYSICAL-TYPE BASE-DATA-TYPE="A_UNICODE2STRING"/>
            </DATA-OBJECT-PROP>

            <DATA-OBJECT-PROP ID="EV_Demo.DOP.ModeFlag">
              <SHORT-NAME>DOP_MODE_FLAG</SHORT-NAME>
              <COMPU-METHOD><CATEGORY>IDENTICAL</CATEGORY></COMPU-METHOD>
              <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                <BIT-LENGTH>4</BIT-LENGTH>
              </DIAG-CODED-TYPE>
              <PHYSICAL-TYPE BASE-DATA-TYPE="A_UINT32"/>
            </DATA-OBJECT-PROP>

            <DATA-OBJECT-PROP ID="EV_Demo.DOP.VarBlob">
              <SHORT-NAME>DOP_VAR_BLOB</SHORT-NAME>
              <COMPU-METHOD><CATEGORY>IDENTICAL</CATEGORY></COMPU-METHOD>
              <DIAG-CODED-TYPE xsi:type="MIN-MAX-LENGTH-TYPE" BASE-DATA-TYPE="A_BYTEFIELD" TERMINATION="END-OF-PDU">
                <MIN-LENGTH>2</MIN-LENGTH>
                <MAX-LENGTH>16</MAX-LENGTH>
              </DIAG-CODED-TYPE>
              <PHYSICAL-TYPE BASE-DATA-TYPE="A_BYTEFIELD"/>
            </DATA-OBJECT-PROP>

            <DATA-OBJECT-PROP ID="EV_Demo.DOP.ScaleLinear">
              <SHORT-NAME>DOP_SCALE_LINEAR</SHORT-NAME>
              <COMPU-METHOD>
                <CATEGORY>SCALE-LINEAR</CATEGORY>
                <COMPU-INTERNAL-TO-PHYS>
                  <COMPU-SCALES>
                    <COMPU-SCALE>
                      <LOWER-LIMIT INTERVAL-TYPE="CLOSED">0</LOWER-LIMIT>
                      <UPPER-LIMIT INTERVAL-TYPE="CLOSED">100</UPPER-LIMIT>
                      <COMPU-RATIONAL-COEFFS>
                        <COMPU-NUMERATOR>
                          <V>0</V>
                          <V>0.5</V>
                        </COMPU-NUMERATOR>
                        <COMPU-DENOMINATOR>
                          <V>1</V>
                        </COMPU-DENOMINATOR>
                      </COMPU-RATIONAL-COEFFS>
                    </COMPU-SCALE>
                    <COMPU-SCALE>
                      <LOWER-LIMIT INTERVAL-TYPE="CLOSED">101</LOWER-LIMIT>
                      <UPPER-LIMIT INTERVAL-TYPE="CLOSED">250</UPPER-LIMIT>
                      <COMPU-RATIONAL-COEFFS>
                        <COMPU-NUMERATOR>
                          <V>-50</V>
                          <V>1</V>
                        </COMPU-NUMERATOR>
                        <COMPU-DENOMINATOR>
                          <V>1</V>
                        </COMPU-DENOMINATOR>
                      </COMPU-RATIONAL-COEFFS>
                    </COMPU-SCALE>
                  </COMPU-SCALES>
                </COMPU-INTERNAL-TO-PHYS>
              </COMPU-METHOD>
              <DIAG-CODED-TYPE xsi:type="STANDARD-LENGTH-TYPE" BASE-DATA-TYPE="A_UINT32">
                <BIT-LENGTH>8</BIT-LENGTH>
              </DIAG-CODED-TYPE>
              <PHYSICAL-TYPE BASE-DATA-TYPE="A_FLOAT64"/>
            </DATA-OBJECT-PROP>
          </DATA-OBJECT-PROPS>

          <STRUCTURES>
            <STRUCTURE ID="EV_Demo.ST.StatusBits">
              <SHORT-NAME>ST_STATUS_BITS</SHORT-NAME>
              <BYTE-SIZE>1</BYTE-SIZE>
              <PARAMS>
                <PARAM xsi:type="VALUE">
                  <SHORT-NAME>DoorState</SHORT-NAME>
                  <BYTE-POSITION>0</BYTE-POSITION>
                  <BIT-POSITION>0</BIT-POSITION>
                  <DOP-REF ID-REF="EV_Demo.DOP.DoorState"/>
                </PARAM>
                <PARAM xsi:type="VALUE">
                  <SHORT-NAME>ModeFlag</SHORT-NAME>
                  <BYTE-POSITION>0</BYTE-POSITION>
                  <BIT-POSITION>4</BIT-POSITION>
                  <DOP-REF ID-REF="EV_Demo.DOP.ModeFlag"/>
                </PARAM>
              </PARAMS>
            </STRUCTURE>

            <STRUCTURE ID="EV_Demo.ST.VarPayload">
              <SHORT-NAME>ST_VAR_PAYLOAD</SHORT-NAME>
              <PARAMS>
                <PARAM xsi:type="VALUE">
                  <SHORT-NAME>RawBlob</SHORT-NAME>
                  <BYTE-POSITION>0</BYTE-POSITION>
                  <DOP-REF ID-REF="EV_Demo.DOP.VarBlob"/>
                </PARAM>
              </PARAMS>
            </STRUCTURE>

            <STRUCTURE ID="EV_Demo.ST.ScaleSensor">
              <SHORT-NAME>ST_SCALE_SENSOR</SHORT-NAME>
              <PARAMS>
                <PARAM xsi:type="VALUE">
                  <SHORT-NAME>ScaledVal</SHORT-NAME>
                  <BYTE-POSITION>0</BYTE-POSITION>
                  <DOP-REF ID-REF="EV_Demo.DOP.ScaleLinear"/>
                </PARAM>
              </PARAMS>
            </STRUCTURE>
          </STRUCTURES>

          <TABLES>
            <TABLE ID="EV_Demo.TBL.RealDID">
              <SHORT-NAME>ECU_DID_TABLE</SHORT-NAME>
              <KEY-DOP-REF ID-REF="SD_Common.DOP.DIDKey"/>
              <TABLE-ROW ID="EV_Demo.TBL.RealDID.R1">
                <SHORT-NAME>StatusBits_0xFD01</SHORT-NAME>
                <KEY>StatusBits_0xFD01</KEY>
                <STRUCTURE-REF ID-REF="EV_Demo.ST.StatusBits"/>
              </TABLE-ROW>
              <TABLE-ROW ID="EV_Demo.TBL.RealDID.R2">
                <SHORT-NAME>VarPayload_0xFD02</SHORT-NAME>
                <KEY>VarPayload_0xFD02</KEY>
                <STRUCTURE-REF ID-REF="EV_Demo.ST.VarPayload"/>
              </TABLE-ROW>
              <TABLE-ROW ID="EV_Demo.TBL.RealDID.R3">
                <SHORT-NAME>ScaleSensor_0xFD03</SHORT-NAME>
                <KEY>ScaleSensor_0xFD03</KEY>
                <STRUCTURE-REF ID-REF="EV_Demo.ST.ScaleSensor"/>
              </TABLE-ROW>
            </TABLE>

            <TABLE ID="EV_Demo.TBL.RealRIDReq">
              <SHORT-NAME>ECU_RID_REQ_TABLE</SHORT-NAME>
              <KEY-DOP-REF ID-REF="SD_Common.DOP.RIDKey"/>
              <TABLE-ROW ID="EV_Demo.TBL.RealRIDReq.R1">
                <SHORT-NAME>EmptyInputRoutine_0xF010</SHORT-NAME>
                <KEY>EmptyInputRoutine_0xF010</KEY>
              </TABLE-ROW>
            </TABLE>

            <TABLE ID="EV_Demo.TBL.RealRIDResp">
              <SHORT-NAME>ECU_RID_RESP_TABLE</SHORT-NAME>
              <KEY-DOP-REF ID-REF="SD_Common.DOP.RIDKey"/>
              <TABLE-ROW ID="EV_Demo.TBL.RealRIDResp.R1">
                <SHORT-NAME>EmptyInputRoutine_0xF010</SHORT-NAME>
                <KEY>EmptyInputRoutine_0xF010</KEY>
                <STRUCTURE-REF ID-REF="SD_Common.ST.RoutinePos"/>
              </TABLE-ROW>
            </TABLE>
          </TABLES>
        </DIAG-DATA-DICTIONARY-SPEC>
        <PARENT-REFS>
          <PARENT-REF xsi:type="BASE-VARIANT-REF" ID-REF="BV_Demo"/>
        </PARENT-REFS>
      </ECU-VARIANT>
    </ECU-VARIANTS>
  </DIAG-LAYER-CONTAINER>
</ODX>
"""


def _build_complex_demo_pdx(tmp_path: Path) -> Path:
    pdx_path = tmp_path / "complex_demo.pdx"
    with zipfile.ZipFile(pdx_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.xml", _INDEX_XML)
        zf.writestr("ComplexDemo.odx-d", _COMPLEX_ODX_D)
    return pdx_path


def test_inheritance_conflict_fallback_strict_restore_and_audit(tmp_path: Path) -> None:
    clear_database_cache()
    pdx_path = _build_complex_demo_pdx(tmp_path)

    # 1. 自动从继承冲突降级加载，且无条件恢复全局 strict_mode=True
    odxtools.exceptions.strict_mode = True
    diag = load_database_diagnostics(pdx_path)
    assert diag.strict_fallback is True
    assert odxtools.exceptions.strict_mode is True
    assert any("inheritance conflict" in w.lower() for w in diag.warnings)

    # 2. 缓存命中验证及清理重置
    t0 = time.perf_counter()
    db_cached = load_database(pdx_path)
    assert db_cached is diag.db
    assert (time.perf_counter() - t0) < 0.1
    clear_database_cache()

    # 3. 体检报告：捕获 ODX_INHERITANCE_CONFLICT、对 ECU_SHARED_DATA 不误报空服务、无跨层误报 ERROR
    report = lint_odx_database(pdx_path)
    assert report.passed is True
    assert report.error_count == 0
    codes = {f.code for f in report.findings}
    assert "ODX_INHERITANCE_CONFLICT" in codes
    assert not any(f.location == "SD_Dict" and f.code == "ODX_LAYER_NO_SERVICES" for f in report.findings)


def test_layer_aware_table_search_and_complex_dop_contracts(tmp_path: Path) -> None:
    clear_database_cache()
    pdx_path = _build_complex_demo_pdx(tmp_path)

    # 1. 表内十六进制 DID / 拼接码 / 例程搜索
    fd01_hits = search_services_and_dids(pdx_path, "EV_Demo", "FD01")
    assert [h["short_name"] for h in fd01_hits] == ["ReadDidByTable"]
    assert fd01_hits[0]["total_matched_rows"] == 1
    assert fd01_hits[0]["matched_table_rows"][0]["short_name"] == "StatusBits_0xFD01"
    assert fd01_hits[0]["matched_table_rows"][0]["key_hex"] == "FD 01"

    combo_hits = search_services_and_dids(pdx_path, "EV_Demo", "22FD02")
    assert [h["short_name"] for h in combo_hits] == ["ReadDidByTable"]
    assert combo_hits[0]["matched_table_rows"][0]["short_name"] == "VarPayload_0xFD02"

    rid_hits = search_services_and_dids(pdx_path, "EV_Demo", "F010")
    assert [h["short_name"] for h in rid_hits] == ["RoutineTrigger"]

    # 2. TableKey + TableStruct + Structure + MinMaxLengthType + ScaleLinear 提取
    did_contract = get_service_contract(pdx_path, "EV_Demo", "ReadDidByTable")
    did_req_key = next(p for p in did_contract.request_parameters if p.short_name == "DID")
    assert did_req_key.param_type == "TableKeyParameter"
    assert did_req_key.table_name == "ECU_DID_TABLE"
    assert [r.short_name for r in did_req_key.table_rows] == [
        "StatusBits_0xFD01",
        "VarPayload_0xFD02",
        "ScaleSensor_0xFD03",
    ]
    assert did_req_key.table_rows[0].key_hex == "FD 01"

    da_param = next(p for p in did_contract.positive_responses[0].parameters if p.short_name == "DA")
    assert da_param.param_type == "TableStructParameter"
    assert da_param.table_key_param == "DID"
    row_by_name = {r.short_name: r for r in da_param.table_rows}
    assert [sp.short_name for sp in row_by_name["StatusBits_0xFD01"].parameters] == ["DoorState", "ModeFlag"]
    assert row_by_name["StatusBits_0xFD01"].parameters[0].compu_method is not None
    assert row_by_name["StatusBits_0xFD01"].parameters[0].compu_method.text_table["1"] == "UNLOCKED"

    var_blob = row_by_name["VarPayload_0xFD02"].parameters[0]
    assert var_blob.length_type == "MinMaxLengthType"
    assert var_blob.min_length == 2
    assert var_blob.max_length == 16

    scaled_val = row_by_name["ScaleSensor_0xFD03"].parameters[0]
    assert scaled_val.compu_method is not None
    assert scaled_val.compu_method.category == "SCALE_LINEAR"
    assert len(scaled_val.compu_method.scales) == 2
    assert scaled_val.compu_method.scales[0].scale_factor == pytest.approx(0.5)
    assert scaled_val.compu_method.scales[1].offset == pytest.approx(-50.0)

    # 3. EndOfPduField + DtcDop (层覆写后 2 个 DTC) + EnvironmentDataDescription
    dtc_contract = get_service_contract(pdx_path, "EV_Demo", "ReadDtcByMask")
    pos_by_name = {p.short_name: p for p in dtc_contract.positive_responses[0].parameters}
    dtc_list_p = pos_by_name["DTCList"]
    assert dtc_list_p.dop_type == "EndOfPduField"
    assert dtc_list_p.min_length == 1
    assert dtc_list_p.max_length == 10
    dtc_sub = {sp.short_name: sp for sp in dtc_list_p.sub_parameters}
    assert dtc_sub["DTC"].dop_type == "DtcDop"
    assert dtc_sub["DTC"].dtc_count == 2

    env_p = pos_by_name["SnapEnv"]
    assert env_p.dop_type == "EnvironmentDataDescription"
    assert env_p.env_data_param_ref == "DTCMask"
    assert env_p.env_data_count == 1
    assert [sp.short_name for sp in env_p.sub_parameters] == ["SnapCounter"]

    # 4. Multiplexer 多路复用提取
    mux_contract = get_service_contract(pdx_path, "EV_Demo", "ReadMuxParam")
    mux_p = next(p for p in mux_contract.positive_responses[0].parameters if p.short_name == "MuxPayload")
    assert mux_p.dop_type == "Multiplexer"
    assert mux_p.mux_switch_key == "DOP_MUX_KEY"
    assert len(mux_p.mux_cases) == 2
    assert any(c.is_default and [sp.short_name for sp in c.parameters] == ["DefaultVal"] for c in mux_p.mux_cases)

    # 5. export_whitelist 汇总校验
    wl = export_whitelist(pdx_path)
    assert len(wl.ecus) == 1
    assert wl.ecus[0].ecu_name == "EV_Demo"


def test_safe_multi_candidate_uds_decode_on_shared_sid(tmp_path: Path) -> None:
    clear_database_cache()
    pdx_path = _build_complex_demo_pdx(tmp_path)

    # 1. 表驱动 DID 请求与正响应位域解包
    dec_req = decode_uds_payload(pdx_path, "EV_Demo", "22 FD 01")
    assert dec_req.matched is True
    assert dec_req.message_kind == "request"
    assert dec_req.service_shortname == "ReadDidByTable"
    assert dec_req.decoded_params["DID"] == "StatusBits_0xFD01"

    dec_pos = decode_uds_payload(pdx_path, "EV_Demo", "62 FD 01 21")
    assert dec_pos.matched is True
    assert dec_pos.message_kind == "positive_response"
    assert dec_pos.service_shortname == "ReadDidByTable"
    assert dec_pos.decoded_params["DA"][0] == "StatusBits_0xFD01"
    assert dec_pos.decoded_params["DA"][1]["DoorState"] == "UNLOCKED"
    assert dec_pos.decoded_params["DA"][1]["ModeFlag"] == 2

    # 2. 同 SID 固定 DID 服务不被表驱动服务炸毁
    dec_fixed = decode_uds_payload(pdx_path, "EV_Demo", "22 F1 90")
    assert dec_fixed.matched is True
    assert dec_fixed.message_kind == "request"
    assert dec_fixed.service_shortname == "ReadDataByIdent_Fixed"

    # 3. 同 SID 多服务负响应聚合候选（不抛异常）
    dec_neg = decode_uds_payload(pdx_path, "EV_Demo", "7F 22 22")
    assert dec_neg.matched is True
    assert dec_neg.message_kind == "negative_response"
    assert dec_neg.decoded_params["NRC"] == "conditionsNotCorrect"
    assert len(dec_neg.candidates) == 2

    # 4. Routine 表驱动请求与正响应
    dec_rc_req = decode_uds_payload(pdx_path, "EV_Demo", "31 01 F0 10")
    assert dec_rc_req.matched is True
    assert dec_rc_req.service_shortname == "RoutineTrigger"
    assert dec_rc_req.decoded_params["RI"] == "EmptyInputRoutine_0xF010"

    dec_rc_pos = decode_uds_payload(pdx_path, "EV_Demo", "71 01 F0 10 00")
    assert dec_rc_pos.matched is True
    assert dec_rc_pos.service_shortname == "RoutineTrigger"
    assert dec_rc_pos.decoded_params["RSR"][1]["routineResult"] == "PASSED"
