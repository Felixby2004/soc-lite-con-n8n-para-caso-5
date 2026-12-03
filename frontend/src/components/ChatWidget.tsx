import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from 'react';
import { Bot, LoaderCircle, MessageCircle, Mic, Send, Volume2, X } from 'lucide-react';
import { sendChatMessage, type ChatTurn } from '@/api/chat';
import { getErrorMessage } from '@/utils/errors';
import { t, useLanguage } from '@/i18n/language';

interface SpeechResultEvent {
  resultIndex: number;
  results: ArrayLike<{ isFinal: boolean; 0: { transcript: string } }>;
}

interface SpeechRecognitionLike {
  lang: string;
  interimResults: boolean;
  maxAlternatives: number;
  onresult: ((event: SpeechResultEvent) => void) | null;
  onerror: ((event: { error: string }) => void) | null;
  onend: (() => void) | null;
  start(): void;
  stop(): void;
}

declare global {
  interface Window {
    SpeechRecognition?: new () => SpeechRecognitionLike;
    webkitSpeechRecognition?: new () => SpeechRecognitionLike;
  }
}

export function ChatWidget(): JSX.Element {
  const language = useLanguage();
  const [open, setOpen] = useState(false);
  const [messages, setMessages] = useState<ChatTurn[]>(() => [{
    role: 'assistant',
    content: t('Hola, soy el asistente de Cyber Soft. ¿En qué puedo ayudarte?'),
  }]);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [recording, setRecording] = useState(false);
  const [error, setError] = useState('');
  const recognitionRef = useRef<SpeechRecognitionLike | null>(null);
  const messagesRef = useRef<HTMLDivElement>(null);

  const SpeechRecognition = typeof window !== 'undefined'
    ? window.SpeechRecognition ?? window.webkitSpeechRecognition
    : undefined;

  useEffect(() => {
    messagesRef.current?.scrollTo({ top: messagesRef.current.scrollHeight, behavior: 'smooth' });
  }, [messages, sending, open]);

  useEffect(() => () => recognitionRef.current?.stop(), []);

  const submit = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    const text = input.trim();
    if (!text || sending) return;
    recognitionRef.current?.stop();
    setRecording(false);
    const nextMessages: ChatTurn[] = [...messages, { role: 'user', content: text }];
    setMessages(nextMessages);
    setInput('');
    setError('');
    setSending(true);
    try {
      const { reply } = await sendChatMessage(nextMessages.slice(-20), language);
      setMessages((current) => [...current, { role: 'assistant', content: reply }]);
    } catch (requestError) {
      setError(getErrorMessage(requestError));
    } finally {
      setSending(false);
    }
  };

  const startVoiceInput = (): void => {
    if (!SpeechRecognition) return;
    if (recording) {
      recognitionRef.current?.stop();
      return;
    }
    const recognition = new SpeechRecognition();
    recognition.lang = language === 'en' ? 'en-US' : 'es-ES';
    recognition.interimResults = false;
    recognition.maxAlternatives = 1;
    recognition.onresult = (event) => {
      const transcript = Array.from(event.results)
        .slice(event.resultIndex)
        .filter((result) => result.isFinal)
        .map((result) => result[0].transcript.trim())
        .filter(Boolean)
        .join(' ');
      if (transcript) setInput((current) => `${current}${current.trim() ? ' ' : ''}${transcript}`);
    };
    recognition.onerror = () => {
      setError(t('No se pudo acceder al micrófono. Revisa los permisos del navegador.'));
      setRecording(false);
    };
    recognition.onend = () => {
      setRecording(false);
      recognitionRef.current = null;
    };
    recognitionRef.current = recognition;
    setError('');
    setRecording(true);
    try {
      recognition.start();
    } catch {
      setRecording(false);
      recognitionRef.current = null;
      setError(t('No se pudo iniciar el reconocimiento de voz.'));
    }
  };

  const speak = (text: string): void => {
    if (!('speechSynthesis' in window)) return;
    window.speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance(text);
    utterance.lang = language === 'en' ? 'en-US' : 'es-ES';
    window.speechSynthesis.speak(utterance);
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>): void => {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      event.currentTarget.form?.requestSubmit();
    }
  };

  const closeChat = (): void => {
    recognitionRef.current?.stop();
    setRecording(false);
    setOpen(false);
  };

  return (
    <div className="soc-chat-widget">
      {open ? (
        <section className="soc-chat-panel" aria-label={t('Asistente de Cyber Soft')}>
          <header className="soc-chat-header">
            <span className="soc-chat-avatar"><Bot size={19} aria-hidden="true" /></span>
            <div className="min-w-0 flex-1">
              <p className="text-sm font-semibold text-slate-100">{t('Asistente Cyber Soft')}</p>
              <p className="text-[11px] text-slate-400">{t('Ayuda para usar Cyber Soft')}</p>
            </div>
            <button type="button" className="soc-chat-icon" onClick={closeChat} aria-label={t('Cerrar chat')}>
              <X size={18} />
            </button>
          </header>

          <div className="soc-chat-privacy">{t('Si Gemini está configurado, recibe los mensajes del chat. Evita compartir datos sensibles o credenciales.')}</div>

          <div className="soc-chat-messages" ref={messagesRef} aria-live="polite">
            {messages.map((message, index) => (
              <div key={`${index}-${message.role}`} className={`soc-chat-row ${message.role === 'user' ? 'is-user' : ''}`}>
                {message.role === 'assistant' ? (
                  <span className="soc-chat-avatar is-small"><Bot size={14} aria-hidden="true" /></span>
                ) : null}
                <div className={`soc-chat-bubble ${message.role === 'user' ? 'is-user' : ''}`}>
                  <p className="whitespace-pre-wrap break-words">{message.content}</p>
                  {message.role === 'assistant' && index > 0 && 'speechSynthesis' in window ? (
                    <button
                      type="button"
                      className="soc-chat-speak"
                      onClick={() => speak(message.content)}
                      aria-label={t('Leer respuesta en voz alta')}
                      title={t('Leer respuesta en voz alta')}
                    >
                      <Volume2 size={14} />
                    </button>
                  ) : null}
                </div>
              </div>
            ))}
            {sending ? (
              <div className="soc-chat-loading"><LoaderCircle size={15} className="animate-spin" />{t('El asistente está respondiendo…')}</div>
            ) : null}
          </div>

          <form className="soc-chat-form" onSubmit={(event) => void submit(event)}>
            {error ? <p className="soc-chat-error" role="alert">{error}</p> : null}
            <div className="flex items-end gap-2">
              <textarea
                className="soc-chat-input"
                value={input}
                onChange={(event) => setInput(event.target.value)}
                onKeyDown={handleKeyDown}
                placeholder={t('Escribe tu mensaje…')}
                aria-label={t('Escribe tu mensaje')}
                rows={1}
                maxLength={4000}
                disabled={sending}
              />
              <button
                type="button"
                className={`soc-chat-icon ${recording ? 'is-recording' : ''}`}
                onClick={startVoiceInput}
                disabled={!SpeechRecognition || sending}
                aria-label={t(recording ? 'Detener grabación' : 'Dictar mensaje')}
                title={!SpeechRecognition ? t('El reconocimiento de voz no está disponible en este navegador') : t(recording ? 'Detener grabación' : 'Dictar mensaje')}
              >
                <Mic size={17} />
              </button>
              <button type="submit" className="soc-chat-send" disabled={!input.trim() || sending} aria-label={t('Enviar mensaje')}>
                <Send size={16} />
              </button>
            </div>
            <p className="mt-1.5 text-[10px] text-slate-500">{t('Enter para enviar · Shift+Enter para nueva línea')}</p>
          </form>
        </section>
      ) : null}
      <button
        type="button"
        className="soc-chat-launcher"
        onClick={() => (open ? closeChat() : setOpen(true))}
        aria-label={t(open ? 'Cerrar asistente' : 'Abrir asistente IA')}
        aria-expanded={open}
      >
        {open ? <X size={22} /> : <MessageCircle size={22} />}
      </button>
    </div>
  );
}

export default ChatWidget;
