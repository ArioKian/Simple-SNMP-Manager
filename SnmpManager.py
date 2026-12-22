
import asyncio
import getpass
import ipaddress
import json
from pysnmp.hlapi.asyncio import (
    SnmpEngine,
    UsmUserData,
    UdpTransportTarget,
    ContextData,
    ObjectType,
    ObjectIdentity,
    get_cmd,
    usmHMACSHAAuthProtocol,
    usmAesCfb128Protocol
)

class SnmpManager:

    def __init__(self):
        self.oidDictionary = {}
        self.agentIp = None
        self.userName = None
        self.password = None
        self.port = None
        self.snmpEngine = None
        self.usmUserData = None
        self.transportTarget = None

    def LoadOids(self, filePath):
        try:
            with open(filePath, "r") as file:
                self.oidDictionary = json.load(file)
        except FileNotFoundError:
            raise FileNotFoundError(f"OID file not found: {filePath}")
        except json.JSONDecodeError as exp:
            raise ValueError(f"Invalid JSON file: {exp}")

    def SetAgentIp(self, ip):
        try: 
            ipaddress.ip_address(ip)
            self.agentIp = ip
        except:
            raise RuntimeError(f"Invalid IP address: {ip}")

    def SetPort(self, port):
        if(port==161 or port==162):
            self.port = port
        else:
            raise RuntimeError("Port is set out of range. Pease set either as 161 or 162")        

    def SetUserName(self, userName):
        self.userName = userName

    def SetPasword(self, password):
        self.password = password

    def CreateSnmpEngine(self):
        try:
            self.snmpEngine = SnmpEngine()
        except Exception as exp:
            raise RuntimeError(f"Failed to create the Snmp Engine. Exception: {exp}")

    def CreateUserData(self):
        try:
            self.usmUserData = UsmUserData(
                userName = self.userName,
                authKey = self.password,
                privKey = self.password,
                authProtocol = usmHMACSHAAuthProtocol,
                privProtocol = usmAesCfb128Protocol
            )
        except Exception as exp:
            raise RuntimeError(f"Failed to create the Usm User Data. Exception: {exp}")

    def CreateTransportTarget(self):
        try: 
            self.transportTarget = UdpTransportTarget(
                (self.agentIp, self.port),
                timeout = 3,
                retries = 3
            )
        except Exception as exp:
            raise RuntimeError(f"Failed to create UDP Transport Target. Exception: {exp}")

    async def GetCmd(self, oid):
        if self.snmpEngine is None:
            raise RuntimeError("SNMP engine has not been created.")
        if self.usmUserData is None:
            raise RuntimeError("SNMP user data has not been configured.")
        if self.transportTarget is None:
            raise RuntimeError("Transport target has not been configured.")

        error_indication, error_status, error_index, var_binds = await get_cmd(
            self.snmpEngine,
            self.usmUserData,
            self.transportTarget,
            ContextData(),
            ObjectType(ObjectIdentity(oid))
        )

        if error_indication:
            print("Communication error:", error_indication)
            return None
        elif error_status:
            print("SNMP error:", error_status.prettyPrint())
            if error_index:
                print("Error at VarBind:", var_binds[int(error_index) - 1][0])
            return None
        else:
            results = []
            print("\nSNMP GET successful!")
            for var_bind in var_binds:
                results.append({
                    "OID": str(var_bind[0]),
                    "Value": var_bind[1].prettyPrint(),
                    "Type": type(var_bind[1]).__name__
                })
            return results