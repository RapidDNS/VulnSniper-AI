/**
 * @name Predictable token
 * @description Tokens used for sensitive tasks should not use predictable values.
 * @kind path-problem
 * @precision medium
 * @problem.severity error
 * @security-severity 5.0
 * @id js/predictable-token
 * @tags security
 *       experimental
 *       external/cwe/cwe-340
 */

import javascript
import DataFlow

class PredictableResultSource extends DataFlow::Node {
  PredictableResultSource() {
    exists(API::Node uuidCallRet |
      uuidCallRet = API::moduleImport("uuid").getMember(["v1", "v3", "v5"]).getReturn()
    |
      this = uuidCallRet.asSource()
    )
  }
}

class TokenAssignmentValueSink extends DataFlow::Node {
  TokenAssignmentValueSink() {
    exists(string name | name.toLowerCase().matches(["%token", "%code"]) |
      exists(PropWrite pw | this = pw.getRhs() | pw.getPropertyName().toLowerCase() = name)
      or
      exists(VariableDeclarator vd | this = vd.getInit().flow() |
        vd.getBindingPattern().getAVariable().getName().toLowerCase() = name
      )
      or
      exists(AssignExpr ae | this = ae.getRhs().flow() |
        ae.getLhs().(VariableAccess).getVariable().getName().toLowerCase() = name
      )
    )
  }
}

module PredictableTokenConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof PredictableResultSource }

  predicate isSink(DataFlow::Node sink) { sink instanceof TokenAssignmentValueSink }

  predicate observeDiffInformedIncrementalMode() { any() }
}

module PredictableTokenFlow = TaintTracking::Global<PredictableTokenConfig>;

import PredictableTokenFlow::PathGraph

from PredictableTokenFlow::PathNode source, PredictableTokenFlow::PathNode sink
where PredictableTokenFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "This token is built from a $@.", source.getNode(),
  "predictable value"
