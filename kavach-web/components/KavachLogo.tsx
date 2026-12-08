"use client";

import React from "react";

interface KavachLogoProps {
  size?: number;
  className?: string;
}

export default function KavachLogo({ size = 30, className = "" }: KavachLogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="Kavach AI Logo"
    >
      <defs>
        <linearGradient id="kavachShieldGrad" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38BDF8" />
          <stop offset="55%" stopColor="#6366F1" />
          <stop offset="100%" stopColor="#818CF8" />
        </linearGradient>
        <linearGradient id="kavachInnerGrad" x1="16" y1="12" x2="48" y2="52" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.24" />
          <stop offset="100%" stopColor="#6366F1" stopOpacity="0.06" />
        </linearGradient>
        <linearGradient id="kavachKGrad" x1="22" y1="19" x2="44" y2="45" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#F8FAFC" />
          <stop offset="100%" stopColor="#BAE6FD" />
        </linearGradient>
      </defs>
      <rect
        x="2"
        y="2"
        width="60"
        height="60"
        rx="16"
        fill="#0B0F19"
        stroke="url(#kavachShieldGrad)"
        strokeOpacity="0.45"
        strokeWidth="1.75"
      />
      <path
        d="M32 10L50 17.2V31.5C50 43.2 42.3 51.6 32 55C21.7 51.6 14 43.2 14 31.5V17.2L32 10Z"
        fill="url(#kavachInnerGrad)"
        stroke="url(#kavachShieldGrad)"
        strokeWidth="2.4"
        strokeLinejoin="round"
      />
      <path d="M25 22V42" stroke="url(#kavachKGrad)" strokeWidth="3.4" strokeLinecap="round" />
      <path
        d="M39.5 22L28.5 32L39.5 42"
        stroke="url(#kavachKGrad)"
        strokeWidth="3.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="32" cy="16.5" r="2.2" fill="#38BDF8" />
    </svg>
  );
}
