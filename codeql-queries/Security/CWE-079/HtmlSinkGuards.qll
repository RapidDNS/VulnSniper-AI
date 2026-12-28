private import javascript

predicate isStaticHtmlExpr(Expr expr) {
  expr instanceof StringLiteral
  or
  expr instanceof NullLiteral
}

predicate isKnownHtmlSanitizerName(string sanitizer_name) {
  sanitizer_name = "sanitize"
  or
  sanitizer_name = "sanitizeHtml"
  or
  sanitizer_name = "configuredSanitize"
  or
  sanitizer_name = "dompurify"
  or
  sanitizer_name = "purify"
}

predicate isKnownHtmlSanitizerCall(Expr expr) {
  exists(CallExpr call, PropAccess callee |
    expr = call and
    callee = call.getCallee() and
    isKnownHtmlSanitizerName(callee.getPropertyName())
  )
  or
  exists(CallExpr call, Identifier callee |
    expr = call and
    callee = call.getCallee() and
    isKnownHtmlSanitizerName(callee.getName())
  )
}

predicate isUseMemoCall(Expr expr) {
  exists(CallExpr call, Identifier callee |
    expr = call and
    callee = call.getCallee() and
    callee.getName() = "useMemo"
  )
  or
  exists(CallExpr call, PropAccess callee |
    expr = call and
    callee = call.getCallee() and
    callee.getPropertyName() = "useMemo"
  )
}

predicate isUseMemoSanitizedExpr(Expr expr) {
  exists(CallExpr memo_call_expr, DataFlow::CallNode memo_call, DataFlow::FunctionNode callback,
    Expr safe_expr |
    expr = memo_call_expr and
    memo_call = DataFlow::valueNode(memo_call_expr) and
    isUseMemoCall(memo_call_expr) and
    callback = memo_call.getCallback(0) and
    callback.getAReturn() = DataFlow::valueNode(safe_expr) and
    isKnownHtmlSanitizerCall(safe_expr)
  )
}

predicate isSanitizedAliasExpr(Expr expr) {
  exists(DataFlow::SourceNode source, Expr safe_expr |
    source = DataFlow::valueNode(expr).getALocalSource() and
    source.asExpr() = safe_expr and
    isKnownHtmlSanitizerCall(safe_expr)
  )
  or
  exists(DataFlow::SourceNode source, Expr safe_expr |
    source = DataFlow::valueNode(expr).getALocalSource() and
    source.asExpr() = safe_expr and
    isUseMemoSanitizedExpr(safe_expr)
  )
  or
  exists(VarAccess access, Expr assigned_expr |
    expr = access and
    assigned_expr = access.getVariable().getAnAssignedExpr() and
    (
      isKnownHtmlSanitizerCall(assigned_expr)
      or
      isUseMemoSanitizedExpr(assigned_expr)
    )
  )
}

predicate isObviouslySafeHtmlExpr(Expr expr) {
  isStaticHtmlExpr(expr)
  or
  isKnownHtmlSanitizerCall(expr)
  or
  isSanitizedAliasExpr(expr)
}
