import {fireEvent, render, screen, waitFor} from "@testing-library/react";
import {QueryClient, QueryClientProvider} from "@tanstack/react-query";
import {LoginEvidence, LoginProtection} from "./LoginProtection";

it("keeps the normal state compact and requires a reason to clear a restriction",async()=>{
  const request=vi.fn().mockResolvedValue(undefined);
  const refresh=vi.fn().mockResolvedValue(undefined);
  const props={path:"/identity/end-users/person",client:{request},refresh};
  const {rerender}=render(<LoginProtection {...props} account={{username:"alex"}}/>);
  expect(screen.queryByText("Reset login restrictions")).toBeNull();
  rerender(<LoginProtection {...props} account={{username:"alex",restrictions:{source:"2030-01-01T10:00:00Z"}}}/>);
  fireEvent.click(screen.getByText("Reset login restrictions"));
  const reason=screen.getByLabelText("Reason *");
  fireEvent.change(reason,{target:{value:"  "}});
  fireEvent.click(screen.getByText("Confirm reset"));
  expect(request).not.toHaveBeenCalled();
  fireEvent.change(reason,{target:{value:"Identity checked"}});
  fireEvent.click(screen.getByText("Confirm reset"));
  await waitFor(()=>expect(refresh).toHaveBeenCalledOnce());
  expect(request).toHaveBeenCalledWith(props.path+"/reset-restrictions",
    {method:"POST",body:{reason:"Identity checked"}});
});

it("loads denial totals only when expanded",async()=>{
  const request=vi.fn().mockResolvedValue({current:[{plane:"portal",first_at:"2030-01-01T10:00:00Z",
    last_at:"2030-01-01T10:01:00Z",invalid:4,restricted:3,capacity:1,total:8}],completed:[]});
  render(<QueryClientProvider client={new QueryClient()}><LoginEvidence client={{request}}/></QueryClientProvider>);
  expect(request).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("Denied sign-ins"));
  expect(await screen.findByText("portal")).toBeInTheDocument();
  expect(screen.getByText("8")).toBeInTheDocument();
});
