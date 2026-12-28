/**
 * @name Unsafe React HTML sink
 * @description Rendering dynamic data through `dangerouslySetInnerHTML`
 *              without an obvious sanitizer may enable DOM XSS.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id js/react-unsafe-html
 * @tags security
 *       external/cwe/cwe-079
 *       external/cwe/cwe-116
 */

import javascript
private import semmle.javascript.security.dataflow.DomBasedXssCustomizations
private import HtmlSinkGuards

from DomBasedXss::DangerouslySetInnerHtmlSink sink, Expr payload
where
  sink.asExpr() = payload and
  not isObviouslySafeHtmlExpr(payload)
select payload,
  "Dynamic data reaches React dangerouslySetInnerHTML without an obvious sanitizer."
