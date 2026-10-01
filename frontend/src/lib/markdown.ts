/** 报告 Markdown 渲染：marked 解析 + DOMPurify 消毒（autoescape 之外的 XSS 防线） */
import DOMPurify from 'dompurify'
import { marked } from 'marked'

marked.setOptions({ gfm: true, breaks: false })

export function renderMarkdown(md: string): string {
  const html = marked.parse(md, { async: false })
  return DOMPurify.sanitize(html)
}
