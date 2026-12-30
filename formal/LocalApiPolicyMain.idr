module LocalApiPolicyMain

import LocalApiPolicyCore

%default total

main : IO ()
main = do
  putStrLn (auditPreflightInt 0 0 1 0 0 0 1048576)
  putStrLn (auditPreflightInt 1 3 1 0 0 0 1048576)
  putStrLn (auditPreflightInt 1 0 1 0 1 0 1048576)
  putStrLn (auditPreflightInt 1 1 0 0 0 0 1048576)
  putStrLn (auditPreflightInt 0 0 1 1 0 0 1048576)
  putStrLn (verifyContractInt 200 200 299 45 5000 1 1 2 2 0 512 1048576)
  putStrLn (verifyContractInt 503 200 299 45 5000 1 1 2 2 0 512 1048576)
  putStrLn (verifyContractInt 200 200 299 45 5000 1 0 2 0 0 512 1048576)
