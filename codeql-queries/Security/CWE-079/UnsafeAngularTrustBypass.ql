/**
 * @name Unsafe Angular trust bypass
 * @description Promoting dynamic data to trusted HTML via `DomSanitizer.bypassSecurityTrustHtml`
 *              disables Angular's built-in sanitization and may enable DOM XSS.
 * @kind problem
 * @problem.severity error
 * @security-severity 8.2
 * @precision medium
 * @id js/angular-unsafe-trust-bypass
 * @tags security
 *       external/cwe/cwe-079
 *       external/cwe/cwe-116
 */

import javascript

predicate isTrustedHtmlCall(DataFlow::MethodCallNode call) {
  call.getMethodName() = "bypassSecurityTrustHtml"
}

predicate isStringLiteral(Expr expr) {
  expr instanceof StringLiteral
}

from DataFlow::MethodCallNode call, Expr payload
where
  isTrustedHtmlCall(call) and
  payload = call.getArgument(0).asExpr() and
  not isStringLiteral(payload)
select payload,
  "Dynamic data is promoted to trusted HTML, disabling Angular sanitization and potentially enabling DOM XSS."
