package com.util;
import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.net.URI;
import java.util.*;

/** Infers a mistyped void signature only in an isolated analysis copy. */
public final class VoidReturnNormalizer {
    private VoidReturnNormalizer() {}
    public static String normalize(String source) {
        var compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) return source;
        var input = new SimpleJavaFileObject(URI.create("string:///Analysis.java"), JavaFileObject.Kind.SOURCE) {
            @Override public CharSequence getCharContent(boolean ignore) { return source; }
        };
        record Edit(int start, int end, String type) {}
        List<Edit> edits = new ArrayList<>();
        try (var files = compiler.getStandardFileManager(null, null, null)) {
            var task = (JavacTask) compiler.getTask(null, files, new DiagnosticCollector<>(), List.of("-proc:none"), null, List.of(input));
            for (var unit : task.parse()) {
                var positions = Trees.instance(task).getSourcePositions();
                new TreeScanner<Void, Map<String, String>>() {
                    @Override public Void visitClass(ClassTree node, Map<String, String> unused) {
                        Map<String,String> fields=new HashMap<>();
                        for (Tree member:node.getMembers()) if(member instanceof VariableTree field)
                            fields.put(field.getName().toString(),field.getType().toString());
                        return super.visitClass(node,fields);
                    }
                    @Override public Void visitMethod(MethodTree method, Map<String, String> fields) {
                        if (method.getBody() == null || method.getReturnType() == null || !"void".equals(method.getReturnType().toString())) return null;
                        Map<String, String> types = new HashMap<>(fields == null ? Map.of() : fields);
                        method.getParameters().forEach(p -> types.put(p.getName().toString(), p.getType().toString()));
                        Set<String> inferred = new HashSet<>();
                        boolean[] bare = {false};
                        new TreeScanner<Void, Void>() {
                            @Override public Void visitClass(ClassTree node, Void p) { return null; }
                            @Override public Void visitLambdaExpression(LambdaExpressionTree node, Void p) { return null; }
                            @Override public Void visitVariable(VariableTree node, Void p) {
                                types.put(node.getName().toString(),node.getType().toString());
                                return super.visitVariable(node,p);
                            }
                            @Override public Void visitReturn(ReturnTree node, Void p) {
                                if (node.getExpression() == null) bare[0] = true;
                                else if (node.getExpression() instanceof IdentifierTree id && types.containsKey(id.getName().toString())) inferred.add(types.get(id.getName().toString()));
                                return null;
                            }
                        }.scan(method.getBody(), null);
                        if (!bare[0] && inferred.size() == 1) {
                            int start = (int) positions.getStartPosition(unit, method.getReturnType());
                            int end = (int) positions.getEndPosition(unit, method.getReturnType());
                            String type=inferred.iterator().next();
                            if (start >= 0 && end > start) {
                                edits.add(new Edit(start, end, type));
                                var statements=method.getBody().getStatements();
                                Tree last=statements.isEmpty() ? null : statements.get(statements.size()-1);
                                boolean fallsThrough=last instanceof VariableTree || last instanceof ExpressionStatementTree
                                        || (last instanceof IfTree branch && branch.getElseStatement()==null);
                                if(fallsThrough) {
                                    int close=(int)positions.getEndPosition(unit,method.getBody())-1;
                                    String value=Set.of("byte","short","int","long","float","double","char").contains(type) ? "0" : "boolean".equals(type) ? "false" : "null";
                                    edits.add(new Edit(close,close,"/* analysis-only fallthrough */ return "+value+"; "));
                                }
                            }
                        }
                        return null;
                    }
                }.scan(unit, null);
            }
        } catch (Exception ignored) { return source; }
        edits.sort(Comparator.comparingInt(Edit::start).reversed());
        var result = new StringBuilder(source);
        for (Edit edit : edits) result.replace(edit.start(), edit.end(), edit.type());
        return result.toString();
    }
}
