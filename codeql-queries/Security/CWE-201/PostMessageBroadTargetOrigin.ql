/**
 * @name Cross-window communication with broad target origin
 * @description Using `postMessage` with a non-literal or broadly permissive target
 *              origin makes it harder to ensure messages only reach trusted windows.
 * @kind problem
 * @problem.severity warning
 * @security-severity 4.8
 * @precision medium
 * @id js/postmessage-broad-target-origin
 * @tags security
 *       external/cwe/cwe-201
 *       external/cwe/cwe-359
 */

import javascript

predicate isPostMessageCall(DataFlow::MethodCallNode call) {
  call.getMethodName() = "postMessage"
}

predicate isBroadOrigin(Expr origin) {
  not origin instanceof ConstantString
  or
  exists(string value |
    value = origin.getStringValue() and
    (
      value = "*"
      or
      value.regexpMatch("(?i)^https?://\\*")
      or
      value.regexpMatch("(?i)^https?://[^/]*\\$\\{")
    )
  )
}

from DataFlow::MethodCallNode call, Expr origin
where
  isPostMessageCall(call) and
  origin = call.getArgument(1).asExpr() and
  isBroadOrigin(origin)
select origin, "This postMessage target origin is overly broad or dynamically constructed."
