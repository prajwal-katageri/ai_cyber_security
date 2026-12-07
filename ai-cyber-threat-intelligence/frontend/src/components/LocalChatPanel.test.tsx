import {fireEvent,render,screen,waitFor} from '@testing-library/react';
import {describe,expect,it,vi} from 'vitest';
import {api} from '../api/client';
import {LocalChatPanel} from './LocalChatPanel';

vi.mock('../api/client',()=>({
  api:{post:vi.fn()},
  errorMessage:(error:Error)=>error.message,
}));

describe('LocalChatPanel',()=>{
  it('opens, sends a local chat prompt and renders the model response',async()=>{
    vi.mocked(api.post).mockResolvedValue({
      data:{reply:'Review the authentication logs.',model:'llama3.2:3b'},
    } as never);

    render(<LocalChatPanel/>);
    fireEvent.click(screen.getByRole('button',{name:'Open local AI assistant'}));
    expect(screen.getByRole('dialog',{name:'Local AI assistant'})).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Message the local AI assistant'),{
      target:{value:'How do I investigate repeated failed logins?'},
    });
    fireEvent.click(screen.getByRole('button',{name:'Send message'}));

    await waitFor(()=>expect(screen.getByText('Review the authentication logs.')).toBeInTheDocument());
    expect(api.post).toHaveBeenCalledWith('/ai/chat',{
      messages:[{role:'user',content:'How do I investigate repeated failed logins?'}],
    });
    expect(screen.getByText('llama3.2:3b')).toBeInTheDocument();
  });
});
