module LocalApiPolicyKernel

import LocalApiPolicyCore

%default total

export
auditPreflightPolicy : Bits32 -> Bits32 -> Bits32 -> Bits32 -> Bits32 -> Bits32 -> Bits32 -> String
auditPreflightPolicy sch host allowPriv secUrl plainSec bodyB maxBodyB =
  auditPreflightInt
    (cast sch)
    (cast host)
    (cast allowPriv)
    (cast secUrl)
    (cast plainSec)
    (cast bodyB)
    (cast maxBodyB)

export
verifyResponseContract :
  Bits32 -> Bits32 -> Bits32 -> Bits32 -> Bits32 ->
  Bits32 -> Bits32 -> Bits32 -> Bits32 -> Bits32 ->
  Bits32 -> Bits32 -> String
verifyResponseContract st minSt maxSt lat maxLat expJ isJ reqT reqP trunc respB maxRespB =
  verifyContractInt
    (cast st)
    (cast minSt)
    (cast maxSt)
    (cast lat)
    (cast maxLat)
    (cast expJ)
    (cast isJ)
    (cast reqT)
    (cast reqP)
    (cast trunc)
    (cast respB)
    (cast maxRespB)
