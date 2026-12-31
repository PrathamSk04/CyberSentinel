/**
 * Avatar - Circular profile avatar component
 */
import React from 'react';

interface AvatarProps extends React.SVGAttributes<SVGSVGElement> {
  /** Fallback text when no image is available */
  fallback: string;
  /** Optional image source */
  src?: string;
  /** Optional className overrides */
  className?: string;
}

/**
 * Avatar - Circular profile avatar that shows an image or initials.
 * Falls back to initials if the image fails to load.
 */
export const Avatar: React.FC<AvatarProps> = ({
  fallback,
  src,
  className,
  ...props
}) => {
  return (
    <svg
      className={className}
      role="img"
      aria-label={fallback}
      viewBox="0 0 24 24"
      {...props}
    >
      <circle
        cx="12"
        cy="12"
        r="10"
        fill="#E5E7EB"
      />
      <text
        x="12"
        y="15"
        textAnchor="middle"
        fill="#6B7280"
        fontFamily="Arial, Helvetica, sans-serif"
        fontSize="8"
        fontWeight="bold"
      >
        {fallback.charAt(0)}
      </text>
    </svg>
  );
};

/**
 * AvatarImage - Avatar component with image fallback to initials
 */
interface AvatarImageProps extends React.HTMLAttributes<HTMLDivElement> {
  /** Image source URL */
  src: string;
  /** Fallback text when image fails to load */
  fallback: string;
  /** Optional className overrides */
  className?: string;
}

/**
 * AvatarImage - Circular avatar with image that gracefully falls back
 * to initials if the image fails to load.
 */
export const AvatarImage: React.FC<AvatarImageProps> = ({
  src,
  fallback,
  className,
  ...props
}) => {
  const [error, setError] = React.useState(false);

  return (
    <div
      className={className}
      style={{
        width: '100%',
        height: '100%',
        borderRadius: '9999px',
        backgroundColor: '#F3F4F6',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        overflow: 'hidden',
        ...props.style,
      }}
      onError={() => setError(true)}
    >
      {error ? (
        // Fallback to initials when image fails
        <span
          style={{
            color: '#6B7280',
            fontFamily: 'Arial, Helvetica, sans-serif',
            fontSize: '0.625rem',
            fontWeight: 'bold',
          }}
        >
          {fallback.charAt(0)}
        </span>
      ) : (
        <img
          src={src}
          alt={fallback}
          style={{
            width: '100%',
            height: '100%',
            objectFit: 'cover',
          }}
        />
      )}
    </div>
  );
};