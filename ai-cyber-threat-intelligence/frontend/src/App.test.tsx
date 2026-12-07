import {describe,it,expect,vi} from 'vitest';
import {render,screen,fireEvent} from '@testing-library/react';
import {MemoryRouter} from 'react-router-dom';
import {Login} from './App';

describe('Login form',()=>{
  it('renders required sign-in controls',()=>{
    render(<MemoryRouter><Login onLogin={vi.fn()}/></MemoryRouter>);
    expect(screen.getByText('Welcome back')).toBeInTheDocument();
    expect(screen.getByLabelText('Username')).toBeInTheDocument();
    expect(screen.getByLabelText('Password')).toBeInTheDocument();
    expect(screen.getByRole('button',{name:/sign in securely/i})).toBeInTheDocument();
  });
  it('allows typing into the username field',()=>{
    render(<MemoryRouter><Login onLogin={vi.fn()}/></MemoryRouter>);
    const input=screen.getByLabelText('Username') as HTMLInputElement;
    fireEvent.change(input,{target:{value:'analyst-demo'}});
    expect(input.value).toBe('analyst-demo');
  });
});
