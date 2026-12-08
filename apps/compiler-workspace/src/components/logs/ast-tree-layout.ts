import type { AstNodeItem, AstStagePayload, IrStagePayload } from '@/lib/compiler/pipeline-client';

export type AstNodeCategory =
  | 'policy-root'
  | 'length'
  | 'require'
  | 'forbid'
  | 'blacklist'
  | 'strength'
  | 'attribute';

export interface AstFieldEntry {
  readonly key: string;
  readonly value: string;
}

export interface AstTreeNode {
  readonly id: string;
  readonly category: AstNodeCategory;
  readonly typeLabel: string;
  readonly title: string;
  readonly nodeType: string;
  readonly value: string;
  readonly line: number | null;
  readonly col: number | null;
  readonly depth: number;
  readonly fields: readonly AstFieldEntry[];
  readonly children: readonly AstTreeNode[];
}

export interface PositionedAstNode {
  readonly node: AstTreeNode;
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
  readonly hasChildren: boolean;
  readonly isCollapsed: boolean;
}

export interface PositionedAstEdge {
  readonly id: string;
  readonly fromId: string;
  readonly toId: string;
  readonly x1: number;
  readonly y1: number;
  readonly x2: number;
  readonly y2: number;
}

export interface AstTreeLayoutResult {
  readonly nodes: readonly PositionedAstNode[];
  readonly edges: readonly PositionedAstEdge[];
  readonly width: number;
  readonly height: number;
  readonly totalTreeNodes: number;
  readonly visibleNodeCount: number;
  readonly truncatedCount: number;
}

export const AST_NODE_WIDTH = 176;
export const AST_NODE_HEIGHT = 56;
export const AST_H_GAP = 20;
export const AST_V_GAP = 48;
export const AST_CANVAS_PADDING = 24;
export const MAX_RENDERED_AST_NODES = 300;
export const AUTO_COLLAPSE_THRESHOLD = 48;

export function getAstCategory(nodeType: string): AstNodeCategory {
  switch (nodeType) {
    case 'LengthConstraint':
      return 'length';
    case 'CharacterConstraint':
      return 'require';
    case 'PatternConstraint':
      return 'forbid';
    case 'DictionaryConstraint':
      return 'blacklist';
    case 'StrengthConstraint':
      return 'strength';
    case 'PolicyAST':
      return 'policy-root';
    default:
      return 'attribute';
  }
}

export function extractAstFields(node: AstNodeItem): AstFieldEntry[] {
  const fields: AstFieldEntry[] = [];
  if (node.boundType !== undefined) fields.push({ key: 'boundType', value: node.boundType });
  if (node.length !== undefined) fields.push({ key: 'length', value: String(node.length) });
  if (node.charClass !== undefined) fields.push({ key: 'charClass', value: node.charClass });
  if (node.minCount !== undefined) fields.push({ key: 'minCount', value: String(node.minCount) });
  if (node.patternType !== undefined) fields.push({ key: 'patternType', value: node.patternType });
  if (node.threshold !== undefined) fields.push({ key: 'threshold', value: String(node.threshold) });
  if (node.blacklistedWord !== undefined) {
    fields.push({ key: 'blacklistedWord', value: `"${node.blacklistedWord}"` });
  }
  if (node.minimumLevel !== undefined) fields.push({ key: 'minimumLevel', value: node.minimumLevel });
  return fields;
}

function formatAstNodeShortLabel(node: AstNodeItem): {
  readonly typeLabel: string;
  readonly title: string;
} {
  switch (node.nodeType) {
    case 'LengthConstraint':
      return {
        typeLabel: 'Length',
        title: `${node.boundType === 'max' ? 'maxLength' : 'minLength'} ${node.length ?? ''}`.trim(),
      };
    case 'CharacterConstraint':
      return {
        typeLabel: 'Require',
        title: `${node.charClass ?? 'char'} >= ${node.minCount ?? ''}`.trim(),
      };
    case 'PatternConstraint':
      return {
        typeLabel: 'Forbid',
        title:
          node.patternType === 'spaces'
            ? 'forbid spaces'
            : `${node.patternType ?? 'pattern'} >= ${node.threshold ?? ''}`.trim(),
      };
    case 'DictionaryConstraint':
      return {
        typeLabel: 'Blacklist',
        title: node.blacklistedWord ? `"${node.blacklistedWord}"` : node.repr,
      };
    case 'StrengthConstraint':
      return {
        typeLabel: 'Strength',
        title: `min ${node.minimumLevel ?? ''}`.trim(),
      };
    default:
      return {
        typeLabel: node.nodeType,
        title: node.repr,
      };
  }
}

export function buildAstTree(ast: AstStagePayload): AstTreeNode {
  const children: AstTreeNode[] = ast.nodes.map((node, idx) => {
    const category = getAstCategory(node.nodeType);
    const { typeLabel, title } = formatAstNodeShortLabel(node);
    const fields = extractAstFields(node);
    const nodeId = `ast-node-${idx}`;
    const leafChildren: AstTreeNode[] = fields.map((f, fIdx) => ({
      id: `${nodeId}-leaf-${fIdx}`,
      category: 'attribute',
      typeLabel: 'Attr',
      title: `${f.key}: ${f.value}`,
      nodeType: 'Attribute',
      value: `${f.key} = ${f.value}`,
      line: typeof node.line === 'number' ? node.line : null,
      col: typeof node.col === 'number' ? node.col : null,
      depth: 2,
      fields: [],
      children: [],
    }));

    return {
      id: nodeId,
      category,
      typeLabel,
      title,
      nodeType: node.nodeType,
      value: node.repr,
      line: typeof node.line === 'number' ? node.line : null,
      col: typeof node.col === 'number' ? node.col : null,
      depth: 1,
      fields,
      children: leafChildren,
    };
  });

  return {
    id: 'ast-root',
    category: 'policy-root',
    typeLabel: 'Policy',
    title: `PolicyAST (${ast.nodes.length})`,
    nodeType: 'PolicyAST',
    value: `Root AST with ${ast.nodeCount} declared node(s)`,
    line: null,
    col: null,
    depth: 0,
    fields: [{ key: 'nodeCount', value: String(ast.nodeCount) }],
    children,
  };
}

export function countTreeNodes(root: AstTreeNode): number {
  let count = 1;
  for (const child of root.children) {
    count += countTreeNodes(child);
  }
  return count;
}

export function getDefaultCollapsedIds(
  root: AstTreeNode,
  autoCollapseThreshold = AUTO_COLLAPSE_THRESHOLD,
): Set<string> {
  const total = countTreeNodes(root);
  const collapsed = new Set<string>();
  if (total <= autoCollapseThreshold) {
    return collapsed;
  }
  const visit = (node: AstTreeNode): void => {
    if (node.depth >= 1 && node.children.length > 0) {
      collapsed.add(node.id);
    }
    for (const child of node.children) {
      visit(child);
    }
  };
  visit(root);
  return collapsed;
}

export function findTreeNodeById(root: AstTreeNode, id: string): AstTreeNode | null {
  if (root.id === id) {
    return root;
  }
  for (const child of root.children) {
    const found = findTreeNodeById(child, id);
    if (found) {
      return found;
    }
  }
  return null;
}

export function doesAstNodeMatchQuery(node: AstTreeNode, normalizedQuery: string): boolean {
  if (!normalizedQuery) {
    return false;
  }
  const haystack = `${node.typeLabel} ${node.title} ${node.nodeType} ${node.value}`.toLowerCase();
  return haystack.includes(normalizedQuery);
}

/**
 * Computes a deterministic top-down tidy tree layout without overlapping nodes,
 * enforcing a hard rendered-node budget (`maxNodes`) for large trees.
 */
export function layoutTidyTree(
  root: AstTreeNode,
  collapsedIds: ReadonlySet<string>,
  maxNodes = MAX_RENDERED_AST_NODES,
): AstTreeLayoutResult {
  const totalTreeNodes = countTreeNodes(root);

  // Build a pruned visible tree obeying collapsedIds and maxNodes (BFS order cap).
  const includedIds = new Set<string>();
  const queue: AstTreeNode[] = [root];
  let visiblePotential = 0;

  while (queue.length > 0) {
    const current = queue.shift()!;
    visiblePotential += 1;
    if (includedIds.size < maxNodes) {
      includedIds.add(current.id);
      if (!collapsedIds.has(current.id)) {
        for (const child of current.children) {
          queue.push(child);
        }
      }
    }
  }

  interface InternalBox {
    readonly node: AstTreeNode;
    readonly children: InternalBox[];
    x: number;
    y: number;
  }

  const buildVisible = (node: AstTreeNode): InternalBox | null => {
    if (!includedIds.has(node.id)) {
      return null;
    }
    const visibleChildren: InternalBox[] = [];
    if (!collapsedIds.has(node.id)) {
      for (const child of node.children) {
        const built = buildVisible(child);
        if (built) {
          visibleChildren.push(built);
        }
      }
    }
    return { node, children: visibleChildren, x: 0, y: 0 };
  };

  const visibleRoot = buildVisible(root);
  if (!visibleRoot) {
    return {
      nodes: [],
      edges: [],
      width: AST_NODE_WIDTH + AST_CANVAS_PADDING * 2,
      height: AST_NODE_HEIGHT + AST_CANVAS_PADDING * 2,
      totalTreeNodes,
      visibleNodeCount: 0,
      truncatedCount: 0,
    };
  }

  let nextLeafSlot = 0;
  let maxDepth = 0;

  const assignPositions = (box: InternalBox): void => {
    if (box.node.depth > maxDepth) {
      maxDepth = box.node.depth;
    }
    box.y = AST_CANVAS_PADDING + box.node.depth * (AST_NODE_HEIGHT + AST_V_GAP);

    if (box.children.length === 0) {
      box.x = AST_CANVAS_PADDING + nextLeafSlot * (AST_NODE_WIDTH + AST_H_GAP);
      nextLeafSlot += 1;
      return;
    }

    for (const child of box.children) {
      assignPositions(child);
    }
    const first = box.children[0]!;
    const last = box.children[box.children.length - 1]!;
    box.x = Math.round((first.x + last.x) / 2);
  };

  assignPositions(visibleRoot);

  const positionedNodes: PositionedAstNode[] = [];
  const positionedEdges: PositionedAstEdge[] = [];
  let maxX = AST_NODE_WIDTH + AST_CANVAS_PADDING;

  const collect = (box: InternalBox): void => {
    if (box.x + AST_NODE_WIDTH > maxX) {
      maxX = box.x + AST_NODE_WIDTH;
    }
    positionedNodes.push({
      node: box.node,
      x: box.x,
      y: box.y,
      width: AST_NODE_WIDTH,
      height: AST_NODE_HEIGHT,
      hasChildren: box.node.children.length > 0,
      isCollapsed: collapsedIds.has(box.node.id),
    });
    for (const child of box.children) {
      positionedEdges.push({
        id: `${box.node.id}->${child.node.id}`,
        fromId: box.node.id,
        toId: child.node.id,
        x1: box.x + Math.round(AST_NODE_WIDTH / 2),
        y1: box.y + AST_NODE_HEIGHT,
        x2: child.x + Math.round(AST_NODE_WIDTH / 2),
        y2: child.y,
      });
      collect(child);
    }
  };

  collect(visibleRoot);

  const width = Math.max(AST_NODE_WIDTH + AST_CANVAS_PADDING * 2, maxX + AST_CANVAS_PADDING);
  const height = Math.max(
    AST_NODE_HEIGHT + AST_CANVAS_PADDING * 2,
    AST_CANVAS_PADDING * 2 + (maxDepth + 1) * AST_NODE_HEIGHT + maxDepth * AST_V_GAP,
  );

  return {
    nodes: positionedNodes,
    edges: positionedEdges,
    width,
    height,
    totalTreeNodes,
    visibleNodeCount: positionedNodes.length,
    truncatedCount: Math.max(0, visiblePotential - positionedNodes.length),
  };
}

export interface IrRuleEntry {
  readonly id: string;
  readonly category: string;
  readonly rule: string;
  readonly value: string;
}

export interface IrRuleGroup {
  readonly id: string;
  readonly title: string;
  readonly category: AstNodeCategory;
  readonly rules: readonly IrRuleEntry[];
}

export function buildIrGroups(ir: IrStagePayload): IrRuleGroup[] {
  const groups: IrRuleGroup[] = [];

  if (ir.length) {
    groups.push({
      id: 'length',
      title: 'Length Bounds',
      category: 'length',
      rules: [
        {
          id: 'ir-length-min',
          category: 'Length',
          rule: 'Minimum length',
          value: ir.length.minLength >= 0 ? `${ir.length.minLength} characters` : 'Unbounded',
        },
        {
          id: 'ir-length-max',
          category: 'Length',
          rule: 'Maximum length',
          value: ir.length.maxLength >= 0 ? `${ir.length.maxLength} characters` : 'Unbounded',
        },
      ],
    });
  }

  if (ir.charClass) {
    groups.push({
      id: 'charClass',
      title: 'Character Classes',
      category: 'require',
      rules: [
        {
          id: 'ir-char-upper',
          category: 'Character',
          rule: 'Minimum uppercase',
          value: String(ir.charClass.minUpper),
        },
        {
          id: 'ir-char-lower',
          category: 'Character',
          rule: 'Minimum lowercase',
          value: String(ir.charClass.minLower),
        },
        {
          id: 'ir-char-digit',
          category: 'Character',
          rule: 'Minimum digits',
          value: String(ir.charClass.minDigit),
        },
        {
          id: 'ir-char-special',
          category: 'Character',
          rule: 'Minimum special characters',
          value: String(ir.charClass.minSpecial),
        },
      ],
    });
  }

  if (ir.pattern) {
    groups.push({
      id: 'pattern',
      title: 'Pattern Restrictions',
      category: 'forbid',
      rules: [
        {
          id: 'ir-pattern-spaces',
          category: 'Pattern',
          rule: 'Whitespace policy',
          value: ir.pattern.forbidSpaces ? 'Forbidden' : 'Allowed',
        },
        {
          id: 'ir-pattern-seq',
          category: 'Pattern',
          rule: 'Sequential characters limit',
          value: ir.pattern.sequenceLimit >= 0 ? `Max ${ir.pattern.sequenceLimit}` : 'Disabled',
        },
        {
          id: 'ir-pattern-rep',
          category: 'Pattern',
          rule: 'Repeated characters limit',
          value: ir.pattern.repetitionLimit >= 0 ? `Max ${ir.pattern.repetitionLimit}` : 'Disabled',
        },
      ],
    });
  }

  if (ir.security) {
    const securityRules: IrRuleEntry[] = [
      {
        id: 'ir-security-strength',
        category: 'Strength',
        rule: 'Minimum strength tier',
        value: ir.security.strengthRequirement || 'none',
      },
      ...(ir.security.blacklist.length > 0
        ? ir.security.blacklist.map((word, idx) => ({
            id: `ir-security-blacklist-${idx}`,
            category: 'Blacklist',
            rule: `Blocked term #${idx + 1}`,
            value: `"${word}"`,
          }))
        : [
            {
              id: 'ir-security-blacklist-none',
              category: 'Blacklist',
              rule: 'Explicit DSL blacklist',
              value: 'None configured',
            },
          ]),
    ];

    groups.push({
      id: 'security',
      title: 'Security & Blocklist',
      category: 'blacklist',
      rules: securityRules,
    });
  }

  return groups;
}
