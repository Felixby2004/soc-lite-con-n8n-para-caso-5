import { http } from './client';

export interface ChatTurn {
  role: 'user' | 'assistant';
  content: string;
}

export interface ChatReply {
  reply: string;
}

export function sendChatMessage(messages: ChatTurn[], language: 'es' | 'en'): Promise<ChatReply> {
  return http.post<ChatReply>('/chat', { messages, language }, { skipErrorToast: true });
}
