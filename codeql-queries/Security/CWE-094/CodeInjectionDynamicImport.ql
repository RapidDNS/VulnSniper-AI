/**
 * @name Code injection from dynamically imported code
 * @description Interpreting unsanitized user input as code allows a malicious user arbitrary
 *              code execution.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.3
 * @precision high
 * @id js/code-injection-dynamic-import
 * @tags security
 *       experimental
 *       external/cwe/cwe-094
 *       external/cwe/cwe-095
 *       external/cwe/cwe-079
 *       external/cwe/cwe-116
 */

import javascript

abstract class Barrier extends DataFlow::Node { }

/** A non-first leaf in a string-concatenation. */
class NonFirstStringConcatLeaf extends Barrier {
  NonFirstStringConcatLeaf() {
    exists(StringOps::ConcatenationRoot root |
      this = root.getALeaf() and
      not this = root.getFirstLeaf()
    )
    or
    exists(DataFlow::CallNode join |
      join = DataFlow::moduleMember("path", "join").getACall() and
      this = join.getArgument([1 .. join.getNumArgument() - 1])
    )
  }
}

/** The input to a dynamic import expression. */
class DynamicImportSink extends DataFlow::ExprNode {
  DynamicImportSink() { this = any(DynamicImportExpr e).getSource().flow() }
}

/** The entrypoint passed to `node:worker_threads` Worker. */
class WorkerThreadsSink extends DataFlow::Node {
  WorkerThreadsSink() {
    this = API::moduleImport("node:worker_threads").getMember("Worker").getParameter(0).asSink()
  }
}

newtype TFlowState =
  TTaint() or
  TUrlConstructor()

module CodeInjectionDynamicImportConfig implements DataFlow::StateConfigSig {
  class FlowState extends TFlowState {
    string toString() {
      this = TTaint() and result = "taint"
      or
      this = TUrlConstructor() and result = "url-constructor"
    }
  }

  predicate isSource(DataFlow::Node source, FlowState state) {
    source instanceof ActiveThreatModelSource and state = TTaint()
  }

  predicate isSink(DataFlow::Node sink) { sink instanceof DynamicImportSink }

  predicate isSink(DataFlow::Node sink, FlowState state) {
    sink instanceof WorkerThreadsSink and state = TUrlConstructor()
  }

  predicate isBarrier(DataFlow::Node node) { node instanceof Barrier }

  predicate isAdditionalFlowStep(
    DataFlow::Node node1, FlowState state1, DataFlow::Node node2, FlowState state2
  ) {
    exists(DataFlow::NewNode newUrl | node2 = newUrl |
      newUrl = DataFlow::globalVarRef("URL").getAnInstantiation() and
      node1 = newUrl.getArgument(0)
    ) and
    state1 = TTaint() and
    state2 = TUrlConstructor()
  }

  predicate observeDiffInformedIncrementalMode() { any() }
}

module CodeInjectionDynamicImportFlow = TaintTracking::GlobalWithState<CodeInjectionDynamicImportConfig>;

import CodeInjectionDynamicImportFlow::PathGraph

from CodeInjectionDynamicImportFlow::PathNode source, CodeInjectionDynamicImportFlow::PathNode sink
where CodeInjectionDynamicImportFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "This module load depends on a $@.", source.getNode(),
  "user-provided value"
