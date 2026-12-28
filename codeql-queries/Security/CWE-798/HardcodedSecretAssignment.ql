/**
 * @name Suspicious hard-coded secret assignment
 * @description Assigning a string literal to a variable or object property whose
 *              name suggests credentials or secrets may expose sensitive data.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision medium
 * @id js/suspicious-hardcoded-secret-assignment
 * @tags security
 *       external/cwe/cwe-259
 *       external/cwe/cwe-321
 *       external/cwe/cwe-798
 */

import javascript

bindingset[name]
predicate isSensitiveName(string name) {
  name.regexpMatch(
    "(?i).*(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|session[_-]?secret|cookie[_-]?secret|jwt[_-]?secret|token|credential|auth[_-]?(token|secret|key|cookie)|oauth[_-]?(token|secret)).*"
  ) and
  not name.regexpMatch(
    "(?i).*(error|err|status|state|reason|message|msg|label|title|text|description|placeholder|hint|tooltip|policy|mode|setting|option).*|.*name$"
  )
}

bindingset[value]
predicate isSafePlaceholder(string value) {
  value.regexpMatch("(?i)^(example|sample|demo|dummy|test|changeme|your[_-]?(key|token|secret|password)).*$")
  or
  value.regexpMatch("^#~#.*#~#$")
}

bindingset[value]
predicate isNumericCodeLiteral(string value) { value.regexpMatch("^[0-9]{6,}$") }

bindingset[value]
predicate isEnumLikeLabel(string value) {
  value.regexpMatch("^[A-Z][A-Z0-9_]{7,}$")
  or
  value.regexpMatch("^[A-Za-z]+(?:[A-Z][a-z0-9]+){2,}$")
  or
  value.regexpMatch("^[a-z][A-Za-z0-9]*_[A-Za-z0-9_]{4,}$")
}

bindingset[name]
predicate isErrorLikeConstantName(string name) {
  name.regexpMatch("^[A-Z0-9]+(?:_[A-Z0-9]+)+$")
  or
  name.regexpMatch("(?i)^(pp|ests?)_e_.*")
}

bindingset[name]
predicate isEnumLikeContainerName(string name) {
  name.regexpMatch(
    "(?i).*(error|errors|status|state|type|types|purpose|purposes|property|properties|param|params|field|fields|constant|constants|enum|reason|reasons|message|messages|string|strings|label|labels|vuln|vulns).*"
  )
}

bindingset[prop, value]
predicate isEnumLikeObjectProperty(ValueProperty prop, string value) {
  (
    exists(VariableDeclarator decl, string containerName |
      decl.getInit().getUnderlyingValue() = prop.getObjectExpr() and
      decl.getBindingPattern() instanceof VarDecl and
      containerName = decl.getBindingPattern().(VarDecl).getVariable().getName() and
      isEnumLikeContainerName(containerName)
    )
    or
    exists(ValueProperty outer, string containerName |
      outer.getInit().getUnderlyingValue() = prop.getObjectExpr() and
      containerName = outer.getName() and
      isEnumLikeContainerName(containerName)
    )
    or
    exists(AssignExpr assign, string containerName |
      assign.getRhs().getUnderlyingValue() = prop.getObjectExpr() and
      (
        containerName = assign.getLhs().(PropAccess).getPropertyName()
        or
        containerName = assign.getLhs().(VarAccess).getVariable().getName()
      ) and
      isEnumLikeContainerName(containerName)
    )
  ) and
  (
    isEnumLikeLabel(value)
    or
    value.toLowerCase() = prop.getName().toLowerCase()
  )
}

predicate isLowValueTestLikePath(Locatable node) {
  node.getFile().getRelativePath().regexpMatch(
    "(?i).*(^|/)(__tests__|test|tests|testing|testhooks?|fixtures?|mocks?|mock|demo|sample)(/|$).*"
  )
}

predicate isInterestingString(Expr expr, string value) {
  expr instanceof ConstantString and
  value = expr.getStringValue() and
  value.length() >= 8 and
  not isSafePlaceholder(value) and
  not isNumericCodeLiteral(value)
}

from Locatable node, string name, string value
where
  (
    exists(VariableDeclarator decl |
      decl.getBindingPattern() instanceof VarDecl and
      name = decl.getBindingPattern().(VarDecl).getVariable().getName() and
      isSensitiveName(name) and
      not isErrorLikeConstantName(name) and
      not isLowValueTestLikePath(decl) and
      node = decl and
      isInterestingString(decl.getInit(), value)
    )
    or
    exists(ValueProperty prop |
      name = prop.getName() and
      isSensitiveName(name) and
      not isErrorLikeConstantName(name) and
      not isLowValueTestLikePath(prop) and
      node = prop and
      isInterestingString(prop.getInit(), value) and
      not isEnumLikeObjectProperty(prop, value)
    )
  )
select node, "Name '" + name + "' contains a suspicious hard-coded secret."
