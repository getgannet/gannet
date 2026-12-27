import { cn } from "@/utils/helpers";
import gannetFull from "@/assets/gannet-full.svg";
import gannetMark from "@/assets/gannet-mark.svg";

type Props = {
  size?: "small" | "default" | "large";
  mobile?: boolean;
};

const sizes = {
  small: {
    desktop: 14,
    mobile: 20,
  },
  default: {
    desktop: 22,
    mobile: 30,
  },
  large: {
    desktop: 24,
    mobile: 40,
  },
};

export const NetBirdLogo = ({ size = "default", mobile = true }: Props) => {
  return (
    <>
      <img
        src={gannetFull}
        height={sizes[size].desktop}
        style={{ height: sizes[size].desktop }}
        alt="Gannet Logo"
        className={cn(mobile && "hidden md:block", "group-hover:opacity-80 transition-all")}
      />
      {mobile && (
        <img
          src={gannetMark}
          width={sizes[size].mobile}
          style={{ width: sizes[size].mobile }}
          alt="Gannet Logo"
          className={cn(mobile && "md:hidden ml-4")}
        />
      )}
    </>
  );
};
