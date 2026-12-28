/**
 * @name Unverified postMessage data reaches HTML sink
 * @description Data received in a `postMessage` handler without origin verification reaches an HTML/DOM sink,
 *              allowing an untrusted sender to trigger DOM XSS.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 8.0
 * @precision medium
 * @id js/postmessage-to-dom-xss
 * @tags security
 *       external/cwe/cwe-079
 *       external/cwe/cwe-940
 */

import javascript
private import PostMessageHandlerGuards
private import semmle.javascript.DynamicPropertyAccess
private import semmle.javascript.JsonParsers
private import semmle.javascript.frameworks.React
private import semmle.javascript.security.dataflow.DomBasedXssCustomizations
private import semmle.javascript.security.dataflow.UnsafeJQueryPluginCustomizations::UnsafeJQueryPlugin as UnsafeJQuery
private import semmle.javascript.security.dataflow.Xss::Shared as Shared

predicate isCreateContextualFragmentCall(CallExpr call) {
  exists(PropAccess callee |
    callee = call.getCallee() and
    callee.getPropertyName() = "createContextualFragment"
  )
}

class UncheckedMessageDomSource extends DataFlow::SourceNode {
  UncheckedMessageDomSource() {
    exists(PostMessageHandler handler, DataFlow::SourceNode messageData |
      not hasOriginCheck(handler) and
      messageData = eventData(DataFlow::TypeTracker::end(), handler) and
      (
        this = messageData
        or
        this = messageData.getAPropertyRead()
        or
        exists(JsonParserCall parse |
          parse.getInput() = messageData.getAPropertyRead() and
          this = parse.getOutput()
        )
      )
    )
  }
}

class PostMessageDomSink extends DataFlow::Node {
  PostMessageDomSink() {
    this instanceof DomBasedXss::Sink
    or
    exists(CallExpr call |
      isCreateContextualFragmentCall(call) and
      this.asExpr() = call.getArgument(0)
    )
    or
    exists(JsxElement element, JsxAttribute attr |
      attr = element.getAttributeByName("content") and
      react().getAMethodCall("lazy").flowsToExpr(element.getNameExpr()) and
      this.asExpr() = attr.getValue()
    )
  }
}

module PostMessageToDomXssConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof UncheckedMessageDomSource }

  predicate isSink(DataFlow::Node sink) { sink instanceof PostMessageDomSink }

  predicate isBarrier(DataFlow::Node node) {
    node instanceof DomBasedXss::Sanitizer or
    DomBasedXss::isOptionallySanitizedNode(node) or
    node = Shared::BarrierGuard::getABarrierNode() or
    node = DataFlow::MakeBarrierGuard<UnsafeJQuery::BarrierGuard>::getABarrierNode() or
    node = DataFlow::MakeBarrierGuard<DomBasedXss::BarrierGuard>::getABarrierNode()
  }

  predicate isAdditionalFlowStep(DataFlow::Node source, DataFlow::Node sink) {
    TaintTracking::sharedTaintStep(source, sink)
    or
    exists(ReactComponent component, string name, DataFlow::PropRead propRead |
      (
        propRead = component.getAPropRead(name)
        or
        propRead = component.getAPreviousPropsSource().getAPropertyRead(name)
      ) and
      source = component.getACandidatePropsValue(name) and
      sink = propRead
    )
    or
    exists(EnumeratedPropName propName |
      source = propName.getASourceObjectRef() and
      sink = propName.getASourceProp()
    )
    or
    exists(DataFlow::PropWrite write, DynamicPropRead read |
      not exists(write.getPropertyName()) and
      source = write.getRhs() and
      write.getBase() = read.getBase() and
      sink = read
    )
  }

  predicate observeDiffInformedIncrementalMode() { any() }
}

module PostMessageToDomXssFlow = TaintTracking::Global<PostMessageToDomXssConfig>;

import PostMessageToDomXssFlow::PathGraph

from PostMessageToDomXssFlow::PathNode source, PostMessageToDomXssFlow::PathNode sink
where PostMessageToDomXssFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Data received from a postMessage handler without origin verification reaches an HTML/DOM sink."
