import io.joern.dataflowengineoss.language.*
import io.joern.x2cpg.X2Cpg
import io.shiftleft.codepropertygraph.generated.EdgeTypes
import io.shiftleft.semanticcpg.language.*
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}

/** Export language-neutral CPG facts consumed by the C/C++ CrySL-like engine. */
@main def exec(cpgFile: String, outFile: String, profile: String = "full"): Unit = {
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

  // Keep only immediate returns in the true arm. A return after the if,
  // in the opposite arm or inside a nested conditional is a different path.
  val fallbackBranches = cpg.controlStructure.controlStructureTypeExact("IF").flatMap { ctrl =>
    val condition = ctrl.condition.code.headOption.getOrElse("")
    val branches = if (!condition.toLowerCase.matches(".*(sm[234]|aes|crypto|cipher|provider).*")) List.empty else ctrl.whenTrue.l.map(("then", _)) ++ ctrl.whenFalse.l.map(("else", _))
    branches.flatMap { case (side, arm) =>
      val statements = if (arm.label == "BLOCK") arm.astChildren.l else List(arm)
      statements.flatMap { stmt =>
        val nodesOfInterest = stmt match {
          case ret: nodes.Return => List(ret)
          case call: nodes.Call => call.ast.isCall.l
          case _ => List.empty
        }
        nodesOfInterest.map { n =>
          Map("condition" -> condition, "arm" -> side, "code" -> n.code,
              "name" -> (if (n.label == "RETURN") "return" else "call"),
              "file" -> fileOf(n), "line" -> n.lineNumber.getOrElse(0))
        }
      }
    }
  }.l

  val methods = cpg.method.map { method =>
    Map(
      "id" -> method.id,
      "name" -> method.name,
      "fullName" -> method.fullName,
      "cfgEntries" -> method.cfgFirst.id.l,
      "emptyBody" -> (!method.isExternal && method.block.nonEmpty && method.block.astChildren.isEmpty),
      "file" -> fileOf(method),
      "line" -> method.lineNumber.getOrElse(0)
    )
  }.l

  val parameters = cpg.method.parameter.map { parameter =>
    Map(
      "id" -> parameter.id,
      "name" -> parameter.name,
      "code" -> parameter.code,
      "index" -> parameter.index,
      "typeFullName" -> parameter.typeFullName,
      "method" -> methodFullNameOf(parameter),
      "file" -> fileOf(parameter),
      "line" -> parameter.lineNumber.getOrElse(0)
    )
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

  val literals = if (profile == "flow") List.empty else cpg.literal.map { literal =>
    Map(
      "id" -> literal.id,
      "code" -> literal.code,
      "typeFullName" -> literal.typeFullName,
      "method" -> methodFullNameOf(literal),
      "file" -> fileOf(literal),
      "line" -> literal.lineNumber.getOrElse(0)
    )
  }.l

  val identifiers = if (profile == "flow" && !sys.env.contains("CRYPTO_SENSITIVE_CATALOG")) List.empty else cpg.identifier.map { identifier =>
    Map(
      "id" -> identifier.id,
      "name" -> identifier.name,
      "code" -> identifier.code,
      "typeFullName" -> identifier.typeFullName,
      "method" -> methodFullNameOf(identifier),
      "file" -> fileOf(identifier),
      "line" -> identifier.lineNumber.getOrElse(0)
    )
  }.l

  val calls = cpg.call.map { call =>
    val arguments = call.argument.map { argument =>
      val value = if (argument.label == "BLOCK") argument.astChildren.l.lastOption else None
      Map(
        "id" -> argument.id,
        "index" -> argument.argumentIndex,
        "code" -> argument.code,
        "valueCode" -> value.map(_.code).getOrElse(""),
        "valueId" -> value.map(_.id).getOrElse(0L),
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

  val astEdges = if (profile == "flow") List.empty else cpg.astNode.flatMap { parent =>
    parent.astChildren.map { child =>
      val parentName = parent match {
        case call: nodes.Call                 => call.name
        case control: nodes.ControlStructure => control.controlStructureType
        case method: nodes.Method             => method.name
        case _                                => ""
      }
      Map(
        "source" -> parent.id,
        "target" -> child.id,
        "sourceLabel" -> parent.label,
        "targetLabel" -> child.label,
        "sourceName" -> parentName,
        "sourceCode" -> parent.code,
        "targetCode" -> child.code,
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

  // Write one collection at a time. Building one ujson tree for a large Java CPG can
  // temporarily require several times the final JSON size and exhaust the Windows page file.
  val writer = Files.newBufferedWriter(Paths.get(outFile), StandardCharsets.UTF_8)
  var firstField = true
  def writeField(name: String, json: String): Unit = {
    if (!firstField) writer.write(",")
    firstField = false
    writer.write(ujson.write(name))
    writer.write(":")
    writer.write(json)
    writer.flush()
  }
  try {
    writer.write("{")
    writeField("schemaVersion", ujson.write("1.0-cpp"))
    writeField("frontend", ujson.write(if (profile == "flow") "JAVASRC/security-flow" else "C/c2cpg"))
    writeField("methodCount", cpgMethodCount.toString)
    writeField("dataflowStatus", ujson.write(if (dataflowFailure.isEmpty) "SUCCESS" else "DEGRADED"))
    writeField("dataflowMessage", ujson.write(dataflowFailure))
    writeField("sensitiveCallEdges", sensitiveCallEdges.iterator.toJson)
    writeField("fallbackBranches", fallbackBranches.iterator.toJson)
    writeField("methods", methods.iterator.toJson)
    writeField("parameters", parameters.iterator.toJson)
    writeField("keyReturns", keyReturns.iterator.toJson)
    writeField("literals", literals.iterator.toJson)
    writeField("identifiers", identifiers.iterator.toJson)
    writeField("calls", calls.iterator.toJson)
    writeField("callEdges", callEdges.iterator.toJson)
    writeField("astEdges", astEdges.iterator.toJson)
    writeField("cfgEdges", cfgEdges.iterator.toJson)
    writeField("ddgEdges", ddgEdges.iterator.toJson)
    writer.write("}")
  } finally writer.close()
}
