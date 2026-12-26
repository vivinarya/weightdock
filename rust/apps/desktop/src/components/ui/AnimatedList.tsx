import React, {
  useRef,
  useState,
  useEffect,
  useCallback,
  type ReactNode,
  type MouseEventHandler,
  type UIEvent,
} from "react";
import { motion, useInView } from "framer-motion";
import { cn } from "../../lib/utils";

interface AnimatedItemProps {
  children: ReactNode;
  delay?: number;
  index: number;
  onMouseEnter?: MouseEventHandler<HTMLDivElement>;
  onClick?: MouseEventHandler<HTMLDivElement>;
}

const AnimatedItem: React.FC<AnimatedItemProps> = ({
  children,
  delay = 0,
  index,
  onMouseEnter,
  onClick,
}) => {
  const ref = useRef<HTMLDivElement>(null);
  const inView = useInView(ref, { amount: 0.35, once: false });

  return (
    <motion.div
      ref={ref}
      data-index={index}
      onMouseEnter={onMouseEnter}
      onClick={onClick}
      initial={{ scale: 0.94, opacity: 0.4 }}
      animate={inView ? { scale: 1, opacity: 1 } : { scale: 0.94, opacity: 0.4 }}
      transition={{ duration: 0.18, delay }}
      className="mb-2 cursor-pointer last:mb-0"
    >
      {children}
    </motion.div>
  );
};

export interface AnimatedListProps {
  items: string[];
  onItemSelect?: (item: string, index: number) => void;
  renderItem?: (item: string, index: number, selected: boolean) => ReactNode;
  showGradients?: boolean;
  enableArrowNavigation?: boolean;
  className?: string;
  itemClassName?: string;
  displayScrollbar?: boolean;
  initialSelectedIndex?: number;
  maxHeightClass?: string;
  gradientFromClass?: string;
}

export const AnimatedList: React.FC<AnimatedListProps> = ({
  items,
  onItemSelect,
  renderItem,
  showGradients = true,
  enableArrowNavigation = false,
  className = "",
  itemClassName = "",
  displayScrollbar = true,
  initialSelectedIndex = -1,
  maxHeightClass = "max-h-[280px]",
  gradientFromClass = "from-[#0D1017]",
}) => {
  const listRef = useRef<HTMLDivElement>(null);
  const [selectedIndex, setSelectedIndex] = useState<number>(initialSelectedIndex);
  const [keyboardNav, setKeyboardNav] = useState<boolean>(false);
  const [topGradientOpacity, setTopGradientOpacity] = useState<number>(0);
  const [bottomGradientOpacity, setBottomGradientOpacity] = useState<number>(0);

  useEffect(() => {
    setSelectedIndex(initialSelectedIndex);
  }, [initialSelectedIndex]);

  const handleItemMouseEnter = useCallback((index: number) => {
    setSelectedIndex(index);
  }, []);

  const handleItemClick = useCallback(
    (item: string, index: number) => {
      setSelectedIndex(index);
      onItemSelect?.(item, index);
    },
    [onItemSelect],
  );

  const handleScroll = (e: UIEvent<HTMLDivElement>) => {
    const { scrollTop, scrollHeight, clientHeight } = e.currentTarget;
    setTopGradientOpacity(Math.min(scrollTop / 40, 1));
    const bottomDistance = scrollHeight - (scrollTop + clientHeight);
    setBottomGradientOpacity(
      scrollHeight <= clientHeight ? 0 : Math.min(bottomDistance / 40, 1),
    );
  };

  useEffect(() => {
    if (!enableArrowNavigation) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (target && ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName)) return;
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setKeyboardNav(true);
        setSelectedIndex((prev) => Math.min(prev + 1, items.length - 1));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setKeyboardNav(true);
        setSelectedIndex((prev) => Math.max(prev - 1, 0));
      } else if (e.key === "Enter" && selectedIndex >= 0 && selectedIndex < items.length) {
        e.preventDefault();
        onItemSelect?.(items[selectedIndex], selectedIndex);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [items, selectedIndex, onItemSelect, enableArrowNavigation]);

  useEffect(() => {
    if (!keyboardNav || selectedIndex < 0 || !listRef.current) return;
    const container = listRef.current;
    const selectedItem = container.querySelector(
      `[data-index="${selectedIndex}"]`,
    ) as HTMLElement | null;
    if (selectedItem) {
      const margin = 36;
      const top = selectedItem.offsetTop;
      const bottom = top + selectedItem.offsetHeight;
      if (top < container.scrollTop + margin) {
        container.scrollTo({ top: top - margin, behavior: "smooth" });
      } else if (bottom > container.scrollTop + container.clientHeight - margin) {
        container.scrollTo({
          top: bottom - container.clientHeight + margin,
          behavior: "smooth",
        });
      }
    }
    setKeyboardNav(false);
  }, [selectedIndex, keyboardNav]);

  return (
    <div className={cn("relative w-full min-w-0", className)}>
      <div
        ref={listRef}
        className={cn(
          "overflow-y-auto pr-1",
          maxHeightClass,
          !displayScrollbar && "scrollbar-none",
        )}
        onScroll={handleScroll}
      >
        {items.map((item, index) => {
          const isSelected = selectedIndex === index;
          return (
            <AnimatedItem
              key={`${item}-${index}`}
              delay={Math.min(index * 0.03, 0.15)}
              index={index}
              onMouseEnter={() => handleItemMouseEnter(index)}
              onClick={() => handleItemClick(item, index)}
            >
              <div
                className={cn(
                  "rounded-lg border px-3 py-2.5 transition-colors duration-150",
                  isSelected
                    ? "border-[#A5A6FF]/40 bg-[#1A1C2A]"
                    : "border-[rgba(226,232,240,0.08)] bg-[#131722] hover:border-[rgba(226,232,240,0.16)]",
                  itemClassName,
                )}
              >
                {renderItem ? (
                  renderItem(item, index, isSelected)
                ) : (
                  <p className="m-0 text-[13px] font-medium text-[#F4F5F7] truncate">{item}</p>
                )}
              </div>
            </AnimatedItem>
          );
        })}
      </div>
      {showGradients && (
        <>
          <div
            className={cn(
              "pointer-events-none absolute left-0 right-0 top-0 h-8 bg-gradient-to-b to-transparent transition-opacity duration-200",
              gradientFromClass,
            )}
            style={{ opacity: topGradientOpacity }}
          />
          <div
            className={cn(
              "pointer-events-none absolute bottom-0 left-0 right-0 h-10 bg-gradient-to-t to-transparent transition-opacity duration-200",
              gradientFromClass,
            )}
            style={{ opacity: bottomGradientOpacity }}
          />
        </>
      )}
    </div>
  );
};

export default AnimatedList;
