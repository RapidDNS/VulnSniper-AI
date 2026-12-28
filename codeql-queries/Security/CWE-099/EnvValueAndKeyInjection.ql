/**
 * @name User controlled arbitrary environment variable injection
 * @description Creating arbitrary environment variables from user-controlled data is unsafe.
 * @kind path-problem
 * @id js/env-key-and-value-injection
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @tags security
 *       experimental
 *       external/cwe/cwe-099
 */

import javascript

module EnvValueAndKeyInjectionConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof ActiveThreatModelSource }

  predicate isSink(DataFlow::Node sink) {
    sink = keyOfEnv() or
    sink = valueOfEnv()
  }

  predicate isAdditionalFlowStep(DataFlow::Node node1, DataFlow::Node node2) {
    exists(DataFlow::InvokeNode ikn |
      ikn = DataFlow::globalVarRef("Object").getAMemberInvocation("keys")
    |
      node1 = ikn.getArgument(0) and
      (
        node2 = ikn.getAChainedMethodCall(["filter", "map"]) or
        node2 = ikn or
        node2 = ikn.getAChainedMethodCall("forEach").getABoundCallbackParameter(0, 0)
      )
    )
  }

  predicate observeDiffInformedIncrementalMode() { any() }
}

module EnvValueAndKeyInjectionFlow = TaintTracking::Global<EnvValueAndKeyInjectionConfig>;

DataFlow::Node keyOfEnv() {
  result =
    NodeJSLib::process().getAPropertyRead("env").getAPropertyWrite().getPropertyNameExpr().flow()
}

DataFlow::Node valueOfEnv() {
  exists(DataFlow::PropWrite envWrite |
    envWrite = NodeJSLib::process().getAPropertyRead("env").getAPropertyWrite() and
    result = envWrite.getRhs()
  )
}

private predicate readToProcessEnv(DataFlow::Node envKey, DataFlow::Node envValue) {
  exists(DataFlow::PropWrite env |
    env = NodeJSLib::process().getAPropertyRead("env").getAPropertyWrite()
  |
    envKey = env.getPropertyNameExpr().flow() and
    envValue = env.getRhs()
  )
}

import EnvValueAndKeyInjectionFlow::PathGraph

from
  EnvValueAndKeyInjectionFlow::PathNode source, EnvValueAndKeyInjectionFlow::PathNode envKey,
  EnvValueAndKeyInjectionFlow::PathNode envValue
where
  EnvValueAndKeyInjectionFlow::flowPath(source, envKey) and
  envKey.getNode() = keyOfEnv() and
  EnvValueAndKeyInjectionFlow::flowPath(source, envValue) and
  envValue.getNode() = valueOfEnv() and
  readToProcessEnv(envKey.getNode(), envValue.getNode())
select envKey.getNode(), source, envKey,
  "This environment variable key and value both depend on a $@.", source.getNode(),
  "user-controlled source"
