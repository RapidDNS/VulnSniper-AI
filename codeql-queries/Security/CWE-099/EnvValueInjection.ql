/**
 * @name User controlled environment variable value injection
 * @description Assigning important environment variables from user-controlled data is unsafe.
 * @kind path-problem
 * @id js/env-value-injection
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @tags security
 *       experimental
 *       external/cwe/cwe-099
 */

import javascript

module EnvValueInjectionConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof RemoteFlowSource }

  predicate isSink(DataFlow::Node sink) {
    exists(DataFlow::PropWrite envWrite |
      envWrite = NodeJSLib::process().getAPropertyRead("env").getAPropertyWrite() and
      sink = envWrite.getRhs()
    )
  }

  predicate observeDiffInformedIncrementalMode() { any() }
}

module EnvValueInjectionFlow = TaintTracking::Global<EnvValueInjectionConfig>;

import EnvValueInjectionFlow::PathGraph

from EnvValueInjectionFlow::PathNode source, EnvValueInjectionFlow::PathNode sink
where EnvValueInjectionFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "This environment variable assignment depends on a $@.",
  source.getNode(), "user-controlled value"
