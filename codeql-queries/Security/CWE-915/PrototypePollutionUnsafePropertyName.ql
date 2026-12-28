/**
 * @name User-controlled prototype-polluting property name
 * @description Assigning attacker-controlled data to dangerous property names such as
 *              `__proto__`, `constructor`, or `prototype` can enable prototype pollution.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.8
 * @precision medium
 * @id js/prototype-pollution-unsafe-property-name
 * @tags security
 *       external/cwe/cwe-471
 *       external/cwe/cwe-915
 */

import javascript
import semmle.javascript.security.dataflow.RemoteFlowSources
import semmle.javascript.dataflow.TaintTracking

private predicate isDangerousPropertyName(string value) {
  value = ["__proto__", "constructor", "prototype"]
}

private predicate isDangerousPropertyLiteral(Expr expr) {
  exists(string value |
    expr.getStringValue() = value and
    isDangerousPropertyName(value)
  )
}

/**
 * A sanitizer guard of form `key === "__proto__"` or `key !== "constructor"`.
 */
private class DangerousPropertyNameEqualityGuard extends DataFlow::ValueNode {
  override EqualityTest astNode;

  DangerousPropertyNameEqualityGuard() { isDangerousPropertyLiteral(astNode.getAnOperand()) }

  predicate blocksExpr(boolean outcome, Expr expr) {
    expr = astNode.getAnOperand() and
    outcome = astNode.getPolarity().booleanNot()
  }
}

/**
 * A sanitizer guard of form `key === "displayName"`.
 */
private class AllowListEqualityGuard extends DataFlow::ValueNode {
  override EqualityTest astNode;

  AllowListEqualityGuard() {
    exists(string value |
      astNode.getAnOperand().getStringValue() = value and
      not isDangerousPropertyName(value)
    ) and
    astNode.getAnOperand() instanceof Literal
  }

  predicate blocksExpr(boolean outcome, Expr expr) {
    expr = astNode.getAnOperand() and
    outcome = astNode.getPolarity()
  }
}

/**
 * A sanitizer guard of form `["__proto__", "constructor"].includes(key)`.
 */
private class DangerousPropertyNameInclusionGuard extends InclusionTest {
  DangerousPropertyNameInclusionGuard() {
    exists(DataFlow::ArrayCreationNode array |
      exists(string value |
        array.getAnElement().getStringValue() = value and
        isDangerousPropertyName(value)
      ) and
      array.flowsTo(this.getContainerNode())
    )
  }

  predicate blocksExpr(boolean outcome, Expr expr) {
    outcome = this.getPolarity().booleanNot() and
    expr = this.getContainedNode().asExpr()
  }
}

private module PrototypePollutionUnsafePropertyNameConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof RemoteFlowSource }

  predicate isSink(DataFlow::Node sink) {
    exists(DataFlow::PropWrite write |
      write.getPropertyNameExpr().flow() = sink and
      not exists(sink.getStringValue())
    )
  }

  predicate isBarrier(DataFlow::Node node) {
    node = DataFlow::MakeBarrierGuard<DangerousPropertyNameEqualityGuard>::getABarrierNode()
    or
    node = DataFlow::MakeBarrierGuard<AllowListEqualityGuard>::getABarrierNode()
    or
    node = DataFlow::MakeBarrierGuard<DangerousPropertyNameInclusionGuard>::getABarrierNode()
  }

  predicate observeDiffInformedIncrementalMode() { any() }
}

module PrototypePollutionUnsafePropertyNameFlow =
  TaintTracking::Global<PrototypePollutionUnsafePropertyNameConfig>;

import PrototypePollutionUnsafePropertyNameFlow::PathGraph

from PrototypePollutionUnsafePropertyNameFlow::PathNode source,
  PrototypePollutionUnsafePropertyNameFlow::PathNode sink
where
  PrototypePollutionUnsafePropertyNameFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "User-controlled data reaches an unguarded dynamic property write and may become `__proto__`, `constructor`, or `prototype`, enabling prototype pollution."
