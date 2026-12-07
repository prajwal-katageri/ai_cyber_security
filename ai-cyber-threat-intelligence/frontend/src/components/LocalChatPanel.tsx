import {useEffect,useRef,useState} from 'react';
import type {FormEvent,KeyboardEvent} from 'react';
import {Bot,ChevronDown,MessageCircle,Send,Trash2,X} from 'lucide-react';
import {api,errorMessage} from '../api/client';
import './LocalChatPanel.css';

type Message = {role:'user'|'assistant';content:string};

export function LocalChatPanel() {
  const [open,setOpen]=useState(false);
  const [messages,setMessages]=useState<Message[]>([]);
  const [draft,setDraft]=useState('');
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [model,setModel]=useState('');
  const endRef=useRef<HTMLDivElement>(null);
  const formRef=useRef<HTMLFormElement>(null);

  useEffect(()=>{
    if(!open)return;
    function closeOnEscape(event:globalThis.KeyboardEvent) {
      if(event.key==='Escape')setOpen(false);
    }
    window.addEventListener('keydown',closeOnEscape);
    return ()=>window.removeEventListener('keydown',closeOnEscape);
  },[open]);

  useEffect(()=>{endRef.current?.scrollIntoView?.({behavior:'smooth'})},[messages,busy,error]);

  async function send(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const content=draft.trim();
    if(!content||busy)return;
    const next=[...messages,{role:'user' as const,content}].slice(-6);
    setMessages(next);
    setDraft('');
    setError('');
    setBusy(true);
    try {
      const response=await api.post('/ai/chat',{messages:next});
      setModel(response.data.model);
      setMessages(current=>[...current,{role:'assistant' as const,content:response.data.reply}].slice(-6));
    } catch (requestError) {
      setError(errorMessage(requestError));
    } finally {
      setBusy(false);
    }
  }

  function handleKeyDown(event:KeyboardEvent<HTMLTextAreaElement>) {
    if(event.key==='Enter'&&(event.ctrlKey||event.metaKey)) {
      event.preventDefault();
      formRef.current?.requestSubmit();
    }
  }

  function clearConversation() {
    setMessages([]);
    setError('');
    setModel('');
  }

  return <>
    {open&&<div className="local-chat-scrim" onMouseDown={event=>{if(event.target===event.currentTarget)setOpen(false)}}/>}
    {open&&<aside className="local-chat-panel" role="dialog" aria-modal="true" aria-labelledby="local-chat-title">
      <header className="local-chat-header">
        <div className="local-chat-brand"><span className="local-chat-icon"><Bot size={19}/></span><div><h2 id="local-chat-title">Local AI assistant</h2><span>{model||'Ollama · local model'}</span></div></div>
        <div className="local-chat-actions">
          <button className="local-chat-icon-button" onClick={clearConversation} disabled={!messages.length||busy} title="Clear conversation" aria-label="Clear conversation"><Trash2 size={16}/></button>
          <button className="local-chat-icon-button" onClick={()=>setOpen(false)} title="Close assistant" aria-label="Close assistant"><X size={18}/></button>
        </div>
      </header>
      <div className="local-chat-messages" aria-live="polite">
        {!messages.length&&<div className="local-chat-welcome">
          <span className="local-chat-welcome-icon"><Bot size={22}/></span>
          <h3>How can I help?</h3>
          <p>Ask about defensive security concepts or how to investigate an alert. I can only use details you share in this chat.</p>
        </div>}
        {messages.map((message,index)=><div className={`local-chat-message ${message.role}`} key={`${index}-${message.role}`}>
          {message.role==='assistant'&&<Bot size={15}/>}<p>{message.content}</p>
        </div>)}
        {busy&&<div className="local-chat-thinking"><span/><span/><span/> Thinking locally…</div>}
        {error&&<div className="local-chat-error" role="alert">{error}</div>}
        <div ref={endRef}/>
      </div>
      <form className="local-chat-form" ref={formRef} onSubmit={send}>
        <label className="local-chat-input-wrap">
          <span className="sr-only">Message the local AI assistant</span>
          <textarea value={draft} onChange={event=>setDraft(event.target.value)} onKeyDown={handleKeyDown} maxLength={1200} rows={3} placeholder="Ask a defensive security question…" disabled={busy}/>
        </label>
        <div className="local-chat-form-foot"><span>Ctrl + Enter to send</span><button className="local-chat-send" type="submit" disabled={busy||!draft.trim()} aria-label="Send message">{busy?<ChevronDown size={16}/>:<Send size={16}/>}</button></div>
      </form>
      <p className="local-chat-privacy">Messages go to local Ollama and aren't saved by this app.</p>
    </aside>}
    {!open&&<button className="local-chat-trigger" onClick={()=>setOpen(true)} aria-expanded={open} aria-label="Open local AI assistant"><MessageCircle size={18}/><span>Local AI</span></button>}
  </>;
}
