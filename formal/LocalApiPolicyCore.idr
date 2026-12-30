module LocalApiPolicyCore

import Decidable.Equality

%default total

public export
data SchemeKind
  = HttpsScheme
  | HttpScheme
  | InvalidScheme

public export
decodeScheme : Integer -> SchemeKind
decodeScheme 0 = HttpsScheme
decodeScheme 1 = HttpScheme
decodeScheme _ = InvalidScheme

public export
isAllowedScheme : SchemeKind -> Bool
isAllowedScheme HttpsScheme = True
isAllowedScheme HttpScheme = True
isAllowedScheme InvalidScheme = False

public export
data HostClass
  = PublicHost
  | LoopbackHost
  | Rfc1918Host
  | LinkLocalMetaHost
  | UnspecifiedHost

public export
decodeHostClass : Integer -> HostClass
decodeHostClass 0 = PublicHost
decodeHostClass 1 = LoopbackHost
decodeHostClass 2 = Rfc1918Host
decodeHostClass 3 = LinkLocalMetaHost
decodeHostClass _ = UnspecifiedHost

public export
isMetaOrInvalidHost : HostClass -> Bool
isMetaOrInvalidHost LinkLocalMetaHost = True
isMetaOrInvalidHost UnspecifiedHost = True
isMetaOrInvalidHost _ = False

public export
isPrivateHost : HostClass -> Bool
isPrivateHost LoopbackHost = True
isPrivateHost Rfc1918Host = True
isPrivateHost _ = False

public export
netAllowed : HostClass -> Bool -> Bool
netAllowed host allowPrivate =
  if isPrivateHost host then allowPrivate else True

public export
data PreflightDecision :
  (scheme : SchemeKind) ->
  (host : HostClass) ->
  (allowPrivate : Bool) ->
  (secretInUrl : Bool) ->
  (plainSecret : Bool) ->
  (bodyBytes : Integer) ->
  (maxBodyBytes : Integer) ->
  Type where
  PreflightBlocked :
    (code : String) ->
    (reason : String) ->
    PreflightDecision scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes
  PreflightWarned :
    (code : String) ->
    (reason : String) ->
    (0 safeScheme : isAllowedScheme scheme = True) ->
    (0 notMeta : isMetaOrInvalidHost host = False) ->
    (0 netOk : netAllowed host allowPrivate = True) ->
    (0 noPlainSecret : not plainSecret = True) ->
    (0 posBudget : (maxBodyBytes > 0) = True) ->
    (0 withinBody : (bodyBytes <= maxBodyBytes) = True) ->
    PreflightDecision scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes
  PreflightAllowed :
    (0 safeScheme : isAllowedScheme scheme = True) ->
    (0 notMeta : isMetaOrInvalidHost host = False) ->
    (0 netOk : netAllowed host allowPrivate = True) ->
    (0 noPlainSecret : not plainSecret = True) ->
    (0 noUrlSecret : not secretInUrl = True) ->
    (0 posBudget : (maxBodyBytes > 0) = True) ->
    (0 withinBody : (bodyBytes <= maxBodyBytes) = True) ->
    PreflightDecision scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes

public export
decidePreflight :
  (scheme : SchemeKind) ->
  (host : HostClass) ->
  (allowPrivate : Bool) ->
  (secretInUrl : Bool) ->
  (plainSecret : Bool) ->
  (bodyBytes : Integer) ->
  (maxBodyBytes : Integer) ->
  PreflightDecision scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes
decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes with (isAllowedScheme scheme) proof schPrf
  decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes | False =
    PreflightBlocked "DISALLOWED_SCHEME" "Only http and https URLs are permitted"
  decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes | True with (isMetaOrInvalidHost host) proof metaPrf
    decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes | True | True =
      case host of
        LinkLocalMetaHost =>
          PreflightBlocked "SSRF_METADATA_BLOCKED" "Cloud metadata and link-local hosts are unconditionally blocked"
        _ =>
          PreflightBlocked "INVALID_HOST_BLOCKED" "Unspecified or invalid host address is blocked"
    decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes | True | False with (maxBodyBytes > 0) proof posPrf
      decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes | True | False | False =
        PreflightBlocked "REQUEST_BODY_TOO_LARGE" "Request body exceeds configured byte budget"
      decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes | True | False | True with (bodyBytes <= maxBodyBytes) proof bodyPrf
        decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes | True | False | True | False =
          PreflightBlocked "REQUEST_BODY_TOO_LARGE" "Request body exceeds configured byte budget"
        decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes | True | False | True | True with (not plainSecret) proof psPrf
          decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes | True | False | True | True | False =
            PreflightBlocked "SECRET_OVER_PLAINTEXT_HTTP" "Refusing to send credentials over plaintext non-loopback HTTP"
          decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes | True | False | True | True | True with (netAllowed host allowPrivate) proof netPrf
            decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes | True | False | True | True | True | False =
              PreflightBlocked "PRIVATE_NETWORK_BLOCKED" "Private or loopback network targets are disabled by policy"
            decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes | True | False | True | True | True | True with (not secretInUrl) proof urlSecPrf
              decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes | True | False | True | True | True | True | False =
                PreflightWarned "SECRET_IN_QUERY_URL" "Sensitive credential parameter detected in URL query string" schPrf metaPrf netPrf psPrf posPrf bodyPrf
              decidePreflight scheme host allowPrivate secretInUrl plainSecret bodyBytes maxBodyBytes | True | False | True | True | True | True | True =
                case host of
                  LoopbackHost =>
                    PreflightWarned "LOOPBACK_LOCAL_TARGET" "Local loopback request allowed under local-first policy" schPrf metaPrf netPrf psPrf posPrf bodyPrf
                  Rfc1918Host =>
                    PreflightWarned "PRIVATE_LAN_TARGET" "RFC1918 private network target allowed under local-first policy" schPrf metaPrf netPrf psPrf posPrf bodyPrf
                  _ =>
                    PreflightAllowed schPrf metaPrf netPrf psPrf urlSecPrf posPrf bodyPrf

public export
jsonSatisfied : Bool -> Bool -> Bool
jsonSatisfied expectJson isValidJson =
  if expectJson then isValidJson else True

public export
data ContractProof :
  (status : Integer) ->
  (minStatus : Integer) ->
  (maxStatus : Integer) ->
  (latencyMs : Integer) ->
  (maxLatencyMs : Integer) ->
  (expectJson : Bool) ->
  (isValidJson : Bool) ->
  (reqTotal : Integer) ->
  (reqPresent : Integer) ->
  (truncated : Bool) ->
  (respBytes : Integer) ->
  (maxRespBytes : Integer) ->
  Type where
  ContractFailed :
    (code : String) ->
    (reason : String) ->
    ContractProof status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes
  ContractPassed :
    (0 statusMinOk : (status >= minStatus) = True) ->
    (0 statusMaxOk : (status <= maxStatus) = True) ->
    (0 latencyOk : (latencyMs <= maxLatencyMs) = True) ->
    (0 jsonOk : jsonSatisfied expectJson isValidJson = True) ->
    (0 keysOk : (reqPresent >= reqTotal) = True) ->
    (0 notTrunc : not truncated = True) ->
    (0 sizeOk : (respBytes <= maxRespBytes) = True) ->
    ContractProof status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes

public export
decideContract :
  (status : Integer) ->
  (minStatus : Integer) ->
  (maxStatus : Integer) ->
  (latencyMs : Integer) ->
  (maxLatencyMs : Integer) ->
  (expectJson : Bool) ->
  (isValidJson : Bool) ->
  (reqTotal : Integer) ->
  (reqPresent : Integer) ->
  (truncated : Bool) ->
  (respBytes : Integer) ->
  (maxRespBytes : Integer) ->
  ContractProof status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes
decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes with (status >= minStatus) proof stMinPrf
  decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes | False =
    ContractFailed "HTTP_STATUS_OUT_OF_RANGE" "HTTP response status fell outside expected contract range"
  decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes | True with (status <= maxStatus) proof stMaxPrf
    decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes | True | False =
      ContractFailed "HTTP_STATUS_OUT_OF_RANGE" "HTTP response status fell outside expected contract range"
    decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes | True | True with (latencyMs <= maxLatencyMs) proof latPrf
      decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes | True | True | False =
        ContractFailed "LATENCY_BUDGET_EXCEEDED" "Response latency exceeded configured SLA ceiling"
      decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes | True | True | True with (jsonSatisfied expectJson isValidJson) proof jsPrf
        decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes | True | True | True | False =
          ContractFailed "INVALID_JSON_PAYLOAD" "Expected valid JSON payload per response contract"
        decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes | True | True | True | True with (reqPresent >= reqTotal) proof keyPrf
          decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes | True | True | True | True | False =
            ContractFailed "MISSING_REQUIRED_SCHEMA_KEYS" "JSON response omitted one or more required contract keys"
          decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes | True | True | True | True | True with (not truncated) proof trPrf
            decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes | True | True | True | True | True | False =
              ContractFailed "RESPONSE_TRUNCATED_OR_OVERSIZED" "Response payload was truncated or exceeded maximum byte limit"
            decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes | True | True | True | True | True | True with (respBytes <= maxRespBytes) proof szPrf
              decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes | True | True | True | True | True | True | False =
                ContractFailed "RESPONSE_TRUNCATED_OR_OVERSIZED" "Response payload was truncated or exceeded maximum byte limit"
              decideContract status minStatus maxStatus latencyMs maxLatencyMs expectJson isValidJson reqTotal reqPresent truncated respBytes maxRespBytes | True | True | True | True | True | True | True =
                ContractPassed stMinPrf stMaxPrf latPrf jsPrf keyPrf trPrf szPrf

public export
auditPreflightInt : Integer -> Integer -> Integer -> Integer -> Integer -> Integer -> Integer -> String
auditPreflightInt schemeCode hostCode allowPrivInt secUrlInt plainSecInt bodyBytes maxBodyBytes =
  case decidePreflight
         (decodeScheme schemeCode)
         (decodeHostClass hostCode)
         (allowPrivInt /= 0)
         (secUrlInt /= 0)
         (plainSecInt /= 0)
         bodyBytes
         maxBodyBytes of
    PreflightBlocked code reason =>
      "{\"decision\":\"BLOCK\",\"allowed\":false,\"code\":\"" ++ code ++ "\",\"reason\":\"" ++ reason ++ "\",\"proof_erased\":true,\"totality\":\"total\"}"
    PreflightWarned code reason _ _ _ _ _ _ =>
      "{\"decision\":\"WARN\",\"allowed\":true,\"code\":\"" ++ code ++ "\",\"reason\":\"" ++ reason ++ "\",\"proof_erased\":true,\"totality\":\"total\"}"
    PreflightAllowed _ _ _ _ _ _ _ =>
      "{\"decision\":\"ALLOW\",\"allowed\":true,\"code\":\"PREFLIGHT_OK\",\"reason\":\"Request satisfies SSRF and credential hygiene invariants\",\"proof_erased\":true,\"totality\":\"total\"}"

public export
verifyContractInt :
  Integer -> Integer -> Integer -> Integer -> Integer ->
  Integer -> Integer -> Integer -> Integer -> Integer ->
  Integer -> Integer -> String
verifyContractInt status minSt maxSt latMs maxLatMs expJson isJson reqTot reqPres truncInt respB maxRespB =
  case decideContract
         status
         minSt
         maxSt
         latMs
         maxLatMs
         (expJson /= 0)
         (isJson /= 0)
         reqTot
         reqPres
         (truncInt /= 0)
         respB
         maxRespB of
    ContractFailed code reason =>
      "{\"verdict\":\"FAIL\",\"passed\":false,\"code\":\"" ++ code ++ "\",\"reason\":\"" ++ reason ++ "\",\"proof_erased\":true,\"totality\":\"total\"}"
    ContractPassed _ _ _ _ _ _ _ =>
      "{\"verdict\":\"PASS\",\"passed\":true,\"code\":\"CONTRACT_VERIFIED\",\"reason\":\"Status, latency, JSON schema, and size invariants verified\",\"proof_erased\":true,\"totality\":\"total\"}"
