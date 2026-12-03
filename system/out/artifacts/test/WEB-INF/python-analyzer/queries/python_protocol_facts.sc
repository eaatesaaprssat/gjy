import io.joern.dataflowengineoss.language.*
import io.joern.x2cpg.X2Cpg
import io.shiftleft.codepropertygraph.generated.EdgeTypes
import io.shiftleft.semanticcpg.language.*
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}

/** Export the CPG facts consumed by the CrySL-like Python protocol engine. */
@main def exec(cpgFile: String, outFile: String): Unit = {
  // Disable import-time default overlays so a single malformed type cannot abort the whole export.
  // The data-flow overlay is applied below under an explicit degradation boundary.
  importCpg(cpgFile, "", false)
  X2Cpg.applyDefaultOverlays(cpg)
  val ddgMethodLimit = sys.env.get("CRYPTO_JOERN_DDG_MAX_METHODS").flatMap(_.toIntOption).getOrElse(2500)
  val cpgMethodCount = cpg.method.size
  val dataflowFailure =
    if (cpgMethodCount > ddgMethodLimit) {
      s"CPG contains $cpgMethodCount methods; skipped global DDG above safe limit $ddgMethodLimit"
    } else try {
      run.ossdataflow
      ""
    } catch {
      case error: Throwable =>
        val message = Option(error.getMessage).getOrElse(error.getClass.getSimpleName)
        System.err.println(s"DDG overlay degraded: $message")
        message
    }

  def methodFullNameOf(node: nodes.StoredNode): String = node match {
    case _: nodes.Annotation        => ""
    case _: nodes.AnnotationLiteral => ""
    case cfg: nodes.CfgNode         => Option(cfg.method).map(_.fullName).getOrElse("")
    case _                          => ""
  }

  def fileOf(node: nodes.StoredNode): String = node match {
    case method: nodes.Method => method.filename
    case _                    => node.file.name.headOption.getOrElse("")
  }

  val methods = cpg.method.map { method =>
    Map(
      "id" -> method.id,
      "name" -> method.name,
      "fullName" -> method.fullName,
      "cfgEntries" -> method.cfgFirst.id.l,
      "file" -> fileOf(method),
      "line" -> method.lineNumber.getOrElse(0)
    )
  }.l

  val calls = cpg.call.map { call =>
    val arguments = call.argument.map { argument =>
      Map(
        "id" -> argument.id,
        "index" -> argument.argumentIndex,
        "keyword" -> argument.argumentName.getOrElse(""),
        "code" -> argument.code,
        "line" -> argument.lineNumber.getOrElse(0)
      )
    }.l
    Map(
      "id" -> call.id,
      "name" -> call.name,
      "methodFullName" -> call.methodFullName,
      "code" -> call.code,
      "file" -> fileOf(call),
      "line" -> call.lineNumber.getOrElse(0),
      "column" -> call.columnNumber.getOrElse(0),
      "caller" -> methodFullNameOf(call),
      "receiver" -> call.receiver.code.headOption.getOrElse(""),
      "arguments" -> arguments
    )
  }.l

  val literals = cpg.literal.map { literal =>
    Map("id" -> literal.id, "code" -> literal.code, "typeFullName" -> literal.typeFullName,
        "method" -> methodFullNameOf(literal), "file" -> fileOf(literal),
        "line" -> literal.lineNumber.getOrElse(0))
  }.l

  val identifiers = cpg.identifier.map { identifier =>
    Map("id" -> identifier.id, "name" -> identifier.name, "code" -> identifier.code,
        "typeFullName" -> identifier.typeFullName, "method" -> methodFullNameOf(identifier),
        "file" -> fileOf(identifier), "line" -> identifier.lineNumber.getOrElse(0))
  }.l

  val sensitiveCallEdges = if (!sys.env.contains("CRYPTO_SENSITIVE_CATALOG")) List.empty else cpg.call.flatMap { call =>
    call.callee.filterNot(_.isExternal).flatMap { callee =>
      val arguments = call.argument.l
      val into = callee.parameter.l.flatMap { p =>
        arguments.filter(_.argumentIndex == p.index).map(a => Map("source" -> a.id, "target" -> p.id))
      }
      val out = callee.ast.isReturn.astChildren.map(r => Map("source" -> r.id, "target" -> call.id)).l
      into ++ out
    }
  }.l

  val callEdges = cpg.call.flatMap { call =>
    call.callee.map { callee =>
      Map(
        "callId" -> call.id,
        "caller" -> methodFullNameOf(call),
        "callee" -> callee.fullName,
        "file" -> fileOf(call),
        "line" -> call.lineNumber.getOrElse(0)
      )
    }
  }.l

  val astEdges = cpg.astNode.flatMap { parent =>
    parent.astChildren.map { child =>
      Map(
        "source" -> parent.id,
        "target" -> child.id,
        "sourceLabel" -> parent.label,
        "targetLabel" -> child.label,
        "file" -> fileOf(parent),
        "line" -> child.lineNumber.getOrElse(0)
      )
    }
  }.l

  val cfgEdges = cpg.method.cfgNode.flatMap { source =>
    source.cfgNext.map { target =>
      Map(
        "source" -> source.id,
        "target" -> target.id,
        "sourceCode" -> source.code,
        "targetCode" -> target.code,
        "method" -> methodFullNameOf(source),
        "file" -> fileOf(source),
        "line" -> source.lineNumber.getOrElse(0)
      )
    }
  }.l

  val ddgEdges = cpg.method.cfgNode.flatMap { target =>
    target.inE(EdgeTypes.REACHING_DEF).map { edge =>
      Map(
        "source" -> edge.src.id,
        "target" -> target.id,
        "variable" -> Option(edge.property).map(_.toString).getOrElse(""),
        "sourceCode" -> (edge.src match {
          case node: nodes.CfgNode => node.code
          case _                   => ""
        }),
        "targetCode" -> target.code,
        "file" -> fileOf(target),
        "line" -> target.lineNumber.getOrElse(0)
      )
    }
  }.l

  val keyReturns = cpg.method.flatMap { method =>
    method.ast.isReturn.flatMap { ret =>
      ret.astChildren.map { expression => Map(
        "id" -> ret.id, "expressionId" -> expression.id, "expression" -> expression.code,
        "method" -> method.fullName, "file" -> method.filename,
        "line" -> ret.lineNumber.getOrElse(0))
      }
    }
  }.l
  val parameters = cpg.method.parameter.map { p => Map(
    "id" -> p.id, "name" -> p.name, "index" -> p.index,
    "method" -> methodFullNameOf(p), "file" -> fileOf(p))
  }.l
  val payload = Map(
    "schemaVersion" -> "2.0",
    "frontend" -> "PYTHONSRC/pysrc2cpg",
    "dataflowStatus" -> (if (dataflowFailure.isEmpty) "SUCCESS" else "DEGRADED"),
    "dataflowMessage" -> dataflowFailure,
    "sensitiveCallEdges" -> sensitiveCallEdges,
    "methods" -> methods,
    "parameters" -> parameters,
    "keyReturns" -> keyReturns,
    "literals" -> literals,
    "identifiers" -> identifiers,
    "calls" -> calls,
    "callEdges" -> callEdges,
    "astEdges" -> astEdges,
    "cfgEdges" -> cfgEdges,
    "ddgEdges" -> ddgEdges
  ).toJsonPretty
  Files.writeString(Paths.get(outFile), payload, StandardCharsets.UTF_8)
}
