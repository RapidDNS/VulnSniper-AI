/**
 * @name Unsafe Vue HTML sink
 * @description Binding dynamic component data into `v-html`
 *              without an obvious sanitizer may enable DOM XSS.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.2
 * @precision medium
 * @id js/vue-unsafe-html
 * @tags security
 *       external/cwe/cwe-079
 *       external/cwe/cwe-116
 */

import javascript
private import semmle.javascript.frameworks.Vue
private import HtmlSinkGuards

from Vue::Component component, Vue::VHtmlAttribute sink, DataFlow::Node source, Expr payload
where
  sink.getAttr().getRoot() =
    component.getTemplateElement().(Vue::Template::HtmlElement).getElement() and
  sink.getAttr().getValue().regexpMatch("(?i)[a-z0-9_]+") and
  source = component.getAPropertyValue(sink.getAttr().getValue()) and
  source.asExpr() = payload and
  not isObviouslySafeHtmlExpr(payload)
select sink.getAttr(),
  "Vue v-html renders dynamic data without an obvious sanitizer."
