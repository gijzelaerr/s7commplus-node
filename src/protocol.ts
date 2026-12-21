/** The first byte of every S7CommPlus frame and of its trailer. */
export const ProtocolID = 0x72;

// Frame versions (the second byte of a frame).
export const VersionV1 = 0x01;
export const VersionV2 = 0x02;
export const VersionV3 = 0x03;
export const VersionSystemEvent = 0xfe;

// Opcodes: the first byte of a message.
export const OpcodeRequest = 0x31;
export const OpcodeResponse = 0x32;
export const OpcodeNotification = 0x33;
/** Seen on some older firmware. */
export const OpcodeResponse2 = 0x02;

// Function codes.
export const FunctionError = 0x04b1;
export const FunctionExplore = 0x04bb;
export const FunctionCreateObject = 0x04ca;
export const FunctionDeleteObject = 0x04d4;
export const FunctionSetVariable = 0x04f2;
export const FunctionGetVariable = 0x04fc;
export const FunctionGetLink = 0x0524;
export const FunctionSetMultiVariables = 0x0542;
export const FunctionGetMultiVariables = 0x054c;
export const FunctionSetVarSubstreamed = 0x057c;
export const FunctionGetVarSubstreamed = 0x0586;
export const FunctionGetVariablesAddress = 0x0590;
export const FunctionInitSSL = 0x05b3;

// Element ids of the object serialization.
export const ElementStartOfObject = 0xa1;
export const ElementTerminatingObject = 0xa2;
export const ElementAttribute = 0xa3;
export const ElementRelation = 0xa4;
export const ElementVartypeList = 0xab;
export const ElementVarnameList = 0xac;

// Datatypes of a PValue.
export const TypeNull = 0x00;
export const TypeBool = 0x01;
export const TypeUSInt = 0x02;
export const TypeUInt = 0x03;
export const TypeUDInt = 0x04;
export const TypeULInt = 0x05;
export const TypeSInt = 0x06;
export const TypeInt = 0x07;
export const TypeDInt = 0x08;
export const TypeLInt = 0x09;
export const TypeByte = 0x0a;
export const TypeWord = 0x0b;
export const TypeDWord = 0x0c;
export const TypeLWord = 0x0d;
export const TypeReal = 0x0e;
export const TypeLReal = 0x0f;
export const TypeTimestamp = 0x10;
export const TypeTimespan = 0x11;
export const TypeRID = 0x12;
export const TypeAID = 0x13;
export const TypeBlob = 0x14;
export const TypeWString = 0x15;
export const TypeVariant = 0x16;
export const TypeStruct = 0x17;
export const TypeS7String = 0x19;

// Object and attribute ids.
export const IDNativeThePLCProgram = 3;
export const IDNativeTheCPUExecUnit = 52;
export const IDGetNewRIDOnServer = 211;
export const IDObjectVariableTypeName = 233;
export const IDClassSubscriptions = 255;
export const IDObjectServerSessionContainer = 285;
export const IDClassServerSession = 287;
export const IDObjectNullServerSession = 288;
export const IDServerSessionClientRID = 300;
export const IDServerSessionRequest = 303;
export const IDServerSessionRole = 299;
export const IDServerSessionRoles = 305;
export const IDServerSessionVersion = 306;
export const IDObjectOMSTypeInfoContainer = 537;
export const IDObjectQualifier = 1256;
export const IDParentRID = 1257;
export const IDCompositionAID = 1258;
export const IDKeyQualifier = 1259;
export const IDEffectiveProtectionLevel = 1842;
export const IDSessionSetupLegitimation = 1830;
export const IDDBValueActual = 2550;
export const IDBlockBlockNumber = 2521;
export const IDDBClass = 2574;
/**
 * ClassId of a technology object's data block, such as a SpeedAxis (DB 333 of a CPU 1512SP F-1 PN FW V4.1.6;
 * s7commplus Ids.TECHNOLOGY_OBJECT_CLASS_RID).
 */
export const IDTechnologyObjectClass = 4600;

/** Whether a ClassId is that of a data block: a DB, or a technology object's DB (s7commplus is_datablock). */
export function isDataBlockClass(classID: number): boolean {
  return classID === IDDBClass || classID === IDTechnologyObjectClass;
}
export const IDControllerAreaValueActual = 3736;
export const IDDBAccessAreaBase = 0x8a0e0000;
export const LIDClassicBlob = 3;

// Controller memory areas, as access areas of a symbolic or absolute address.
export const AreaInputs = 80;
export const AreaOutputs = 81;
export const AreaMarkers = 82;

// The TSAPs an S7CommPlus client connects with.
export const LocalTSAP = 0x0600;
export const RemoteTSAP = "SIMATIC-ROOT-HMI";

export function readFunction(fn: number): boolean {
  switch (fn) {
    case FunctionGetMultiVariables:
    case FunctionExplore:
    case FunctionGetVarSubstreamed:
    case FunctionGetLink:
    case FunctionGetVariable:
    case FunctionGetVariablesAddress:
      return true;
  }
  return false;
}

export function flags34Function(fn: number): boolean {
  switch (fn) {
    case FunctionDeleteObject:
    case FunctionExplore:
    case FunctionGetMultiVariables:
    case FunctionGetVarSubstreamed:
    case FunctionSetMultiVariables:
    case FunctionSetVariable:
      return true;
  }
  return false;
}
