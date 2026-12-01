#!/usr/bin/env python3
"""
Harness de validação da SARA (baseado em AST, com a gramática C# do tree-sitter).

Este script existe porque o ambiente de geração do relatório não dispunha do
SDK .NET / NuGet, então a ferramenta C# com Roslyn em ../src não pôde ser
compilada ali. Para ainda assim produzir resultados reais e reproduzíveis sobre
código C# real, as mesmas seis regras de detecção são reimplementadas aqui sobre
uma árvore sintática abstrata (AST) C# de verdade (a gramática C# do tree-sitter).

Observação sobre fidelidade: o tree-sitter fornece apenas a árvore sintática, sem
modelo semântico. Então este harness faz a metade sintática de cada regra; a
ferramenta Roslyn ainda resolve símbolos/tipos para reduzir falsos positivos.
Onde o Roslyn confirmaria um achado semanticamente, este harness o marca como
"syntactic".

Uso:
    python3 sara_harness.py <caminho> [--json OUT] [--ground-truth GT.json]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, asdict
from datetime import datetime, timezone

import tree_sitter_c_sharp as tscs
from tree_sitter import Language, Parser

LANG = Language(tscs.language())
PARSER = Parser(LANG)

# Metadados das regras (id, título, severidade, CWE, OWASP), espelham as regras em C#.
RULES = {
    "SARA-R1": ("Injeção de SQL por concatenação ou interpolação de strings", "High", "CWE-89", "A03:2021-Injection"),
    "SARA-R2": ("Segredo hardcoded no código-fonte", "High", "CWE-798", "API8:2023-Security Misconfiguration"),
    "SARA-R3": ("Uso de primitiva criptográfica fraca ou obsoleta", "High", "CWE-327", "A02:2021-Cryptographic Failures"),
    "SARA-R4": ("Configuração insegura do ASP.NET", "Medium", "CWE-16", "API8:2023-Security Misconfiguration"),
    "SARA-R5": ("Ação recebe um modelo sem validação automática", "Medium", "CWE-20", "API3:2023-Input Validation"),
    "SARA-R6": ("Validação de certificado TLS desabilitada", "High", "CWE-295", "A02:2021-Cryptographic Failures"),
}

WEAK_CRYPTO = {
    "MD5", "SHA1", "DES", "TripleDES", "RC2",
    "MD5CryptoServiceProvider", "SHA1CryptoServiceProvider", "DESCryptoServiceProvider",
    "TripleDESCryptoServiceProvider", "RC2CryptoServiceProvider", "SHA1Managed", "MD5Cng", "SHA1Cng",
}
RAW_SQL_METHODS = {"FromSqlRaw", "ExecuteSqlRaw", "ExecuteSqlRawAsync", "ExecuteSqlCommand", "ExecuteSqlCommandAsync"}
MUTATING_VERBS = {"HttpPost", "HttpPut", "HttpPatch"}
TLS_CALLBACKS = {"ServerCertificateCustomValidationCallback", "ServerCertificateValidationCallback",
                 "RemoteCertificateValidationCallback"}
SIMPLE_TYPES = {"string", "int", "long", "short", "byte", "bool", "double", "float", "decimal",
                "Guid", "DateTime", "DateTimeOffset", "char", "object",
                "int?", "long?", "Guid?", "DateTime?", "bool?"}

import re
SENSITIVE_NAME = re.compile(
    r"(password|passwd|pwd|secret|api_?key|access_?key|client_?secret|private_?key|token|connection_?string|conn_?str)",
    re.IGNORECASE)
CONN_WITH_PWD = re.compile(r"(password|pwd)\s*=\s*[^;\"]+", re.IGNORECASE)
PLACEHOLDERS = {"changeme", "your_api_key_here", "todo", "xxxxx", "none", "null"}


@dataclass
class Finding:
    rule_id: str
    rule_title: str
    severity: str
    cwe: str
    owasp: str
    file: str
    line: int
    column: int
    message: str
    snippet: str
    semantically_confirmed: bool = False


# Auxiliares do tree-sitter
def text(node) -> str:
    return node.text.decode("utf-8", "replace")


def simple_name(name: str) -> str:
    return name.rsplit(".", 1)[-1] if "." in name else name


def walk(node):
    """Percorre todos os nós em pré-ordem."""
    yield node
    for child in node.children:
        yield from walk(child)


def field(node, name):
    return node.child_by_field_name(name)


def string_value(literal_node) -> str:
    raw = text(literal_node)
    raw = raw.lstrip("@$")
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        raw = raw[1:-1]
    return raw


def snippet_of(node) -> str:
    s = " ".join(text(node).split())
    return s if len(s) <= 160 else s[:157] + "..."


def attr_names(node) -> set[str]:
    """Nomes simples de atributos declarados diretamente em um nó de classe/método."""
    names = set()
    for child in node.named_children:
        if child.type == "attribute_list":
            for attr in child.named_children:
                if attr.type == "attribute":
                    nm = field(attr, "name")
                    if nm is not None:
                        names.add(simple_name(text(nm)))
    return names


def first_argument_expr(call_node):
    args = field(call_node, "arguments")
    if args is None:
        return None
    for a in args.named_children:
        if a.type == "argument":
            kids = a.named_children
            return kids[-1] if kids else None
    return None


def is_dynamic_string(node) -> bool:
    """Verdadeiro para 'a' + x (não constante) ou $"...{x}...": string montada em tempo de execução."""
    if node is None:
        return False
    if node.type == "binary_expression":
        op = field(node, "operator")
        if op is not None and text(op) == "+":
            return any(d.type in ("identifier", "member_access_expression",
                                  "invocation_expression", "element_access_expression")
                       for d in walk(node))
        return False
    if node.type == "interpolated_string_expression":
        return any(d.type == "interpolation" for d in walk(node))
    return False


# Implementações das regras
class Analyzer:
    def __init__(self, path: str, rel: str):
        self.rel = rel
        with open(path, "rb") as fh:
            self.source = fh.read()
        self.tree = PARSER.parse(self.source)
        self.findings: list[Finding] = []

    def report(self, node, rule_id: str, message: str, confirmed: bool = False):
        title, severity, cwe, owasp = RULES[rule_id]
        r, c = node.start_point[0], node.start_point[1]
        self.findings.append(Finding(rule_id, title, severity, cwe, owasp,
                                     self.rel, r + 1, c + 1, message, snippet_of(node), confirmed))

    def run(self) -> list[Finding]:
        root = self.tree.root_node
        is_root_file = os.path.basename(self.rel) in ("Program.cs", "Startup.cs")

        # Estado do R4 por arquivo
        saw_https = False
        saw_pipeline = False
        pipeline_anchor = None

        for node in walk(root):
            t = node.type

            # R1: injeção SQL
            if t == "object_creation_expression":
                ty = field(node, "type")
                if ty is not None and simple_name(text(ty)) == "SqlCommand":
                    expr = first_argument_expr(node)
                    if is_dynamic_string(expr):
                        self.report(node, "SARA-R1",
                                    "O texto do comando SQL é montado a partir de valores concatenados ou interpolados; "
                                    "use consultas parametrizadas (SqlParameter).")
            if t == "invocation_expression":
                fn = field(node, "function")
                if fn is not None and fn.type == "member_access_expression":
                    nm = simple_name(text(field(fn, "name")))
                    if nm in RAW_SQL_METHODS and is_dynamic_string(first_argument_expr(node)):
                        self.report(node, "SARA-R1",
                                    f"O SQL bruto passado para {nm} é montado a partir de concatenação ou interpolação; "
                                    "prefira SQL bruto parametrizado.")

            # R3: criptografia fraca (criação de objeto / Create() / CipherMode.ECB)
            if t == "object_creation_expression":
                ty = field(node, "type")
                if ty is not None and simple_name(text(ty)) in WEAK_CRYPTO:
                    self.report(node, "SARA-R3",
                                f"'{simple_name(text(ty))}' é quebrado ou obsoleto; use SHA-256 ou superior, ou AES-GCM.")
            if t == "invocation_expression":
                fn = field(node, "function")
                if fn is not None and fn.type == "member_access_expression" \
                        and simple_name(text(field(fn, "name"))) == "Create":
                    owner = simple_name(text(field(fn, "expression")))
                    if owner in WEAK_CRYPTO:
                        self.report(node, "SARA-R3",
                                    f"'{owner}.Create()' instancia um algoritmo quebrado ou obsoleto.")
            if t == "member_access_expression":
                if simple_name(text(field(node, "name"))) == "ECB" \
                        and simple_name(text(field(node, "expression"))) == "CipherMode":
                    self.report(node, "SARA-R3", "O modo de cifra ECB expõe padrões do texto claro; use AES-GCM.")

            # R2: segredos hardcoded
            if t == "variable_declarator":
                name_node = field(node, "name")
                value = None
                for ch in node.named_children:
                    if ch is not name_node:
                        value = ch
                if name_node is not None and value is not None and value.type == "string_literal":
                    self._inspect_secret(text(name_node), value, node)
            if t == "assignment_expression":
                right = field(node, "right")
                left = field(node, "left")
                if right is not None and right.type == "string_literal" and left is not None:
                    if left.type == "member_access_expression":
                        target = simple_name(text(field(left, "name")))
                    else:
                        target = text(left)
                    self._inspect_secret(target, right, node)

            # R6: validação TLS desabilitada
            if t == "assignment_expression":
                left = field(node, "left")
                right = field(node, "right")
                if left is not None and left.type == "member_access_expression" \
                        and simple_name(text(field(left, "name"))) in TLS_CALLBACKS:
                    if self._lambda_returns_true(right) or "DangerousAcceptAnyServerCertificateValidator" in text(right):
                        self.report(node, "SARA-R6",
                                    "A validação do certificado do servidor é ignorada (o callback sempre aceita); "
                                    "isso quebra o TLS e permite ataques man-in-the-middle.")

            # R5: validação de input ausente (consciente de framework)
            if t == "class_declaration":
                self._check_controller_validation(node)

            # R4: coleta sinais de configuração (apenas no ponto de composição)
            if is_root_file and t == "invocation_expression":
                fn = field(node, "function")
                if fn is not None and fn.type == "member_access_expression":
                    method = simple_name(text(field(fn, "name")))
                    if method == "AllowAnyOrigin":
                        self.report(node, "SARA-R4",
                                    "O CORS usa AllowAnyOrigin(), expondo a API a qualquer site; "
                                    "restrinja com WithOrigins(...).")
                    elif method == "UseDeveloperExceptionPage":
                        self.report(node, "SARA-R4",
                                    "UseDeveloperExceptionPage() expõe stack traces; proteja com IsDevelopment().")
                    elif method == "UseHttpsRedirection":
                        saw_https = True
                    elif method in ("UseRouting", "UseEndpoints", "MapControllers", "MapControllerRoute"):
                        saw_pipeline = True
                        pipeline_anchor = pipeline_anchor or node

        # Pós-processamento do R4: pipeline web sem redirecionamento HTTPS
        if is_root_file and saw_pipeline and not saw_https and pipeline_anchor is not None:
            self.report(pipeline_anchor, "SARA-R4",
                        "O pipeline de requisições nunca chama UseHttpsRedirection(); adicione (e HSTS) para forçar o TLS.")

        return self.findings

    def _inspect_secret(self, identifier: str, literal_node, anchor):
        value = string_value(literal_node)
        if not value.strip() or len(value) < 5:
            return
        name_secret = bool(SENSITIVE_NAME.search(identifier))
        conn_pwd = bool(CONN_WITH_PWD.search(value))
        if not name_secret and not conn_pwd:
            return
        if "{" in value or value.strip().lower() in PLACEHOLDERS:
            return
        why = ("A string de conexão embute uma senha no código-fonte."
               if conn_pwd and not name_secret
               else f"O identificador '{identifier}' recebe um literal de segredo hardcoded.")
        self.report(anchor, "SARA-R2",
                    why + " Mova segredos para configuração ou variáveis de ambiente, ou um gerenciador de segredos.")

    def _lambda_returns_true(self, node) -> bool:
        if node is None or node.type != "lambda_expression":
            return False
        body = field(node, "body")
        if body is None:
            return False
        if body.type == "boolean_literal":
            return text(body) == "true"
        if body.type == "block":
            stmts = [c for c in body.named_children]
            if len(stmts) == 1 and stmts[0].type == "return_statement":
                ret = stmts[0].named_children
                return len(ret) == 1 and ret[0].type == "boolean_literal" and text(ret[0]) == "true"
        return False

    def _check_controller_validation(self, cls):
        name_node = field(cls, "name")
        class_name = text(name_node) if name_node is not None else ""
        attrs = attr_names(cls)

        base_list = None
        for ch in cls.named_children:
            if ch.type == "base_list":
                base_list = ch
        bases = {simple_name(text(b)) for b in base_list.named_children} if base_list else set()

        is_controller = class_name.endswith("Controller") or bool(bases & {"ControllerBase", "Controller"})
        if not is_controller or "ApiController" in attrs:
            return

        body = field(cls, "body")
        if body is None:
            return
        for method in body.named_children:
            if method.type != "method_declaration":
                continue
            m_attrs = attr_names(method)
            if not (m_attrs & MUTATING_VERBS):
                continue
            params = field(method, "parameters")
            if params is None:
                continue
            for p in params.named_children:
                if p.type != "parameter":
                    continue
                p_type = field(p, "type")
                if p_type is None:
                    continue
                tn = text(p_type)
                if simple_name(tn) in SIMPLE_TYPES or "CancellationToken" in tn:
                    continue
                if "FromServices" in attr_names(p):
                    continue
                mname = text(field(method, "name"))
                self.report(method, "SARA-R5",
                            f"A ação '{mname}' recebe o modelo '{tn}', mas o controlador não tem [ApiController]; "
                            "o ModelState não é validado automaticamente.")
                break


# Driver + métricas
def collect_files(path: str) -> list[str]:
    if os.path.isfile(path):
        return [path]
    out = []
    for root, _, files in os.walk(path):
        if f"{os.sep}bin{os.sep}" in root + os.sep or f"{os.sep}obj{os.sep}" in root + os.sep:
            continue
        for f in files:
            if f.endswith(".cs"):
                out.append(os.path.join(root, f))
    return sorted(out)


def analyze(path: str, base: str) -> list[Finding]:
    findings: list[Finding] = []
    for f in collect_files(path):
        rel = os.path.relpath(f, base)
        findings.extend(Analyzer(f, rel).run())
    findings.sort(key=lambda x: (x.file, x.line, x.rule_id))
    return findings


def compute_metrics(findings: list[Finding], ground_truth: dict, all_files: list[str]) -> dict:
    """Matriz de confusão na granularidade (arquivo, regra) sobre todos os arquivos de teste."""
    rule_ids = list(RULES.keys())
    detected = {(f.file, f.rule_id) for f in findings}
    truth = {(fl, r) for fl, rs in ground_truth.items() for r in rs}

    tp = fp = fn = tn = 0
    for fl in all_files:
        for r in rule_ids:
            is_true = (fl, r) in truth
            is_pred = (fl, r) in detected
            if is_true and is_pred:
                tp += 1
            elif not is_true and is_pred:
                fp += 1
            elif is_true and not is_pred:
                fn += 1
            else:
                tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3)}


def main():
    ap = argparse.ArgumentParser(description="Harness de validação da SARA (tree-sitter C#)")
    ap.add_argument("path")
    ap.add_argument("--base", default=None, help="diretório base para caminhos relativos (padrão: path)")
    ap.add_argument("--json", default=None)
    ap.add_argument("--ground-truth", default=None)
    args = ap.parse_args()

    base = args.base or (args.path if os.path.isdir(args.path) else os.path.dirname(args.path))
    findings = analyze(args.path, base)

    by_rule: dict[str, int] = {}
    for f in findings:
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1

    document = {
        "tool": "SARA (validation harness, tree-sitter C#)",
        "schema": "sara-findings/1.0",
        "generatedAtUtc": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total": len(findings),
            "high": sum(1 for f in findings if f.severity == "High"),
            "medium": sum(1 for f in findings if f.severity == "Medium"),
            "low": sum(1 for f in findings if f.severity == "Low"),
            "byRule": by_rule,
        },
        "findings": [asdict(f) for f in findings],
    }

    if args.ground_truth:
        with open(args.ground_truth, encoding="utf-8") as fh:
            gt = json.load(fh)
        all_files = sorted({os.path.relpath(f, base) for f in collect_files(args.path)})
        document["metrics"] = compute_metrics(findings, gt, all_files)

    # Resumo no console
    print(f"SARA harness: {len(findings)} achado(s) em {len(set(f.file for f in findings))} arquivo(s)")
    for rid in RULES:
        print(f"  {rid}: {by_rule.get(rid, 0)}")
    if "metrics" in document:
        m = document["metrics"]
        print(f"  métricas: VP={m['tp']} FP={m['fp']} FN={m['fn']} VN={m['tn']} "
              f"precisão={m['precision']} revocação={m['recall']} F1={m['f1']}")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(document, fh, indent=2, ensure_ascii=False)
        print(f"  JSON gravado em {args.json}")


if __name__ == "__main__":
    main()
