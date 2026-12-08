DIFF_STYLES = """
.diff{border:1px solid #cad4dd;border-radius:.45rem}
.diff summary{padding:.65rem .85rem;font-weight:650}
.diff summary span{margin-left:.6rem;color:#415368;font-variant-numeric:tabular-nums}
.diff>p{margin:.6rem .85rem}
.diff-view{overflow-x:auto}
.diff-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));min-width:32rem}
.diff-head{background:#eef2f6}
.diff-head>div{display:flex;justify-content:space-between;gap:.5rem;padding:.55rem .75rem}
.diff-grid>*+*{border-left:1px solid #cad4dd}
.diff-grid ul{padding:0;margin:0;list-style:none}
.diff-category{font-size:.85rem;margin:0;padding:.3rem .75rem;border-block:1px solid #cad4dd;background:#f6f8fa}
.diff-grid li{display:grid;grid-template-columns:1rem minmax(0,1fr);gap:.4rem;padding:.4rem .65rem;border-bottom:1px solid #cad4dd66}
.diff-sign{font:700 1rem/1.6 ui-monospace,monospace}
.diff-removed{background:#ffebe9;color:#70211f}
.diff-added{background:#e6ffec;color:#114527}
.diff-grid .diff-empty{display:block;background:#fafbfc;color:#536275}
.diff-version{display:block}
"""
