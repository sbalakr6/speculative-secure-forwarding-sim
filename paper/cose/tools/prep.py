import re
src=open('/home/user/workspace/ssf-sim/paper/cose/manuscript.tex').read()
aux=open('/home/user/workspace/ssf-sim/paper/cose/manuscript.aux').read()
labels={m.group(1):m.group(2) for m in re.finditer(r'\\newlabel\{([^}]+)\}\{\{([^}]*)\}',aux)}
body=src[src.index(r'\end{frontmatter}')+len(r'\end{frontmatter}'):src.index(r'\end{document}')]
fm=src[src.index(r'\begin{frontmatter}'):src.index(r'\end{frontmatter}')]
abstract=re.search(r'\\begin\{abstract\}(.*?)\\end\{abstract\}',fm,re.S).group(1).strip()
kw=re.search(r'\\begin\{keyword\}(.*?)\\end\{keyword\}',fm,re.S).group(1).strip().replace(r'\sep',';')
title=re.search(r'\\title\{(.*?)\}\n',fm).group(1)
front=(r'\section*{Abstract}'+'\n'+abstract+'\n\n'+r'\noindent\textbf{Keywords:} '+kw+'\n\n')
body=front+body
# macros
body=body.replace(r'\us','\\,µs ').replace(r'\ms','\\,ms ').replace(r'\Gbps','\\,Gbps ')
body=body.replace(r'\Wmax','W^{\\max}_f')
body=re.sub(r'\\,µs (?=[\.,;:\)\]])','\\,µs',body); body=re.sub(r'\\,ms (?=[\.,;:\)\]])','\\,ms',body); body=re.sub(r'\\,Gbps (?=[\.,;:\)\]])','\\,Gbps',body)
body=re.sub(r'(\\,(?:µs|ms|Gbps)) (?=[\}\$])',r'\1',body)
# refs
body=re.sub(r'\\(?:eq)?ref\{([^}]+)\}',lambda m: labels.get(m.group(1),'??'),body)
# resizebox
body=re.sub(r'\\resizebox\{[^}]*\}\{!\}\{%\n(\\begin\{tabular\}.*?\\end\{tabular\})\}',r'\1',body,flags=re.S)
body=re.sub(r'figures/(\w+)\.pdf',r'\1.png',body)
# number equations
n=[0]
def eq(m):
    inner=m.group(2); inner=re.sub(r'\\label\{[^}]*\}','',inner).strip()
    if m.group(1)=='align':
        rows=[r.strip() for r in inner.split('\\\\')]
        out=[]
        for r in rows:
            n[0]+=1; out.append('$$'+r.replace('&','')+r'\qquad('+str(n[0])+')$$')
        return '\n'.join(out)
    n[0]+=1
    return '$$'+inner+r'\qquad('+str(n[0])+')$$'
body=re.sub(r'\\begin\{(equation|align)\}(.*?)\\end\{\1\}',eq,body,flags=re.S)
# captions numbering
cnt={'figure':0,'table':0}
def env(m):
    kind=m.group(1); cnt[kind]+=1; s=m.group(0)
    lab='Figure' if kind=='figure' else 'Table'
    return s.replace(r'\caption{',r'\caption{'+lab+' '+str(cnt[kind])+'. ',1)
body=re.sub(r'\\begin\{(figure|table)\*?\}.*?\\end\{\1\*?\}',env,body,flags=re.S)
body=body.replace(r'\bibliographystyle{elsarticle-harv}','').replace(r'\bibliography{references}',r'\section*{References}'+'\n'+r'\begin{refsfixme}\end{refsfixme}')
pre=src[:src.index(r'\begin{document}')]
pre=re.sub(r'\\documentclass\[[^\]]*\]\{elsarticle\}',r'\\documentclass{article}',pre)
pre=pre.replace(r'\journal{Computers \& Security}','')
pre=re.sub(r'\\newcommand\{\\(us|ms|Gbps|Wmax)\}.*\n','',pre)
body=re.sub(r'\\paragraph\{([^}]*)\}\s*',lambda m: '\\textbf{'+m.group(1)+('' if m.group(1).rstrip()[-1:] in '.?' else '.')+'} ',body)
body=body.replace(' ;',';').replace(r'W^{\max}_f',r'W^{\mathrm{max}}_f').replace(r'\sum_f',r'\sum\nolimits_f')
body=body.replace('REFSPLACEHOLDER','')
open('pre.tex','w').write(pre+'\\begin{document}\n'+body.replace(r'\begin{refsfixme}\end{refsfixme}','REFSHERE')+'\\end{document}\n')
print(n, cnt, title)
