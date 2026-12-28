/**
 * @name Unsafe HTML fragment parsing
 * @description Reparsing dynamic HTML through `createContextualFragment`
 *              without an obvious sanitizer may enable DOM XSS.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id js/html-fragment-parsing-from-input
 * @tags security
 *       external/cwe/cwe-079
 *       external/cwe/cwe-116
 */

import javascript
private import HtmlSinkGuards

predicate isCreateContextualFragmentCall(CallExpr call) {
  exists(PropAccess callee |
    callee = call.getCallee() and
    callee.getPropertyName() = "createContextualFragment"
  )
}

from CallExpr call, Expr payload
where
  isCreateContextualFragmentCall(call) and
  payload = call.getArgument(0) and
  not isObviouslySafeHtmlExpr(payload)
select payload,
  "Dynamic HTML is reparsed via createContextualFragment without an obvious sanitizer."
