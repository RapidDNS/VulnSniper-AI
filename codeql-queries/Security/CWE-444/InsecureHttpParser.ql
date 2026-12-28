/**
 * @name Insecure HTTP parser
 * @description Using an insecure HTTP parser can lead to HTTP request smuggling issues.
 * @kind problem
 * @problem.severity warning
 * @security-severity 9.0
 * @precision high
 * @id js/insecure-http-parser
 * @tags security
 *       experimental
 *       external/cwe/cwe-444
 */

import javascript

DataFlow::InvokeNode nodeInvocation() {
  result instanceof ClientRequest
  or
  result instanceof Http::ServerDefinition
}

DataFlow::ObjectLiteralNode nodeOptions() { result.flowsTo(nodeInvocation().getAnArgument()) }

from DataFlow::PropWrite disable
where
  exists(DataFlow::SourceNode env |
    env = NodeJSLib::process().getAPropertyRead("env") and
    disable = env.getAPropertyWrite("NODE_OPTIONS") and
    disable.getRhs().getStringValue().matches("%--insecure-http-parser%")
  )
  or
  (
    disable = nodeOptions().getAPropertyWrite("insecureHTTPParser")
    or
    exists(API::Node nodeInvk | nodeInvk.getAnInvocation() = nodeInvocation() |
      disable.getRhs() = nodeInvk.getAParameter().getMember("insecureHTTPParser").asSink()
    )
  ) and
  disable.getRhs().(AnalyzedNode).getTheBooleanValue() = true
select disable, "Allowing invalid HTTP headers is strongly discouraged."
