import React from 'react';
import { Github, Instagram, GraduationCap, Users } from 'lucide-react';
import rupanjanPhoto from '../assets/contributors/rupanjan-dutta.jpg';
import souvikPhoto from '../assets/contributors/souvik-saha.jpg';

interface ContributorProfile {
  name: string;
  college: string;
  photo: string;
  github: string;
  instagram: string;
}

const CONTRIBUTORS: ContributorProfile[] = [
  {
    name: 'Rupanjan Dutta',
    college: 'MCKV Institute of Engineering',
    photo: rupanjanPhoto,
    github: 'https://github.com/RupanjanDutta2006',
    instagram: 'https://www.instagram.com/rpxn_real/',
  },
  {
    name: 'Souvik Saha',
    college: 'Techno Bengal Institute of Engineering',
    photo: souvikPhoto,
    github: 'https://github.com/S0u1k',
    instagram: 'https://www.instagram.com/ret2life_/',
  },
];

export const Contributors: React.FC = () => {
  return (
    <div className="max-w-5xl mx-auto px-4 sm:px-6 lg:px-8 py-10 space-y-10 font-sans">
      {/* Header */}
      <div className="text-center space-y-3">
        <div className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-[#ff5500]/15 text-[#ff5500] border border-[#ff5500]/30 text-xs font-bold uppercase tracking-wider font-mono">
          <Users size={14} /> Project Team
        </div>
        <h1 className="text-3xl sm:text-4xl font-extrabold text-[#141416] tracking-tight">
          Contributors
        </h1>
        <p className="text-sm text-[#52504c] max-w-xl mx-auto font-medium">
          Meet the developers behind Threatix AI.
        </p>
      </div>

      {/* Contributor Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-8 max-w-4xl mx-auto">
        {CONTRIBUTORS.map((person) => (
          <div
            key={person.name}
            className="group bg-white border border-[#dedad2] rounded-3xl overflow-hidden shadow-sm hover:shadow-xl hover:-translate-y-1.5 transition-all duration-300 flex flex-col"
          >
            {/* Consistent Cropped Portrait Container */}
            <div className="relative w-full aspect-[4/5] bg-[#f7f5f0] overflow-hidden">
              <img
                src={person.photo}
                alt={person.name}
                className="w-full h-full object-cover object-top group-hover:scale-105 transition-transform duration-500"
              />
            </div>

            {/* Profile Info & Social Links */}
            <div className="p-6 flex flex-col justify-between flex-grow space-y-4">
              <div>
                <h2 className="text-xl font-extrabold text-[#141416] tracking-tight">
                  {person.name}
                </h2>
                <div className="mt-1.5 flex items-center gap-2 text-xs sm:text-sm text-[#52504c] font-medium">
                  <GraduationCap size={16} className="text-[#ff5500] shrink-0" />
                  <span>{person.college}</span>
                </div>
              </div>

              <div className="pt-3 border-t border-[#dedad2] flex items-center gap-3">
                <a
                  href={person.github}
                  target="_blank"
                  rel="noopener noreferrer"
                  aria-label={`${person.name} GitHub`}
                  className="flex-1 inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-[#141416] hover:bg-[#ff5500] text-white text-xs font-bold font-mono transition-colors duration-200"
                >
                  <Github size={15} />
                  <span>GitHub</span>
                </a>
                <a
                  href={person.instagram}
                  target="_blank"
                  rel="noopener noreferrer"
                  aria-label={`${person.name} Instagram`}
                  className="flex-1 inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-[#f7f5f0] hover:bg-[#141416] text-[#141416] hover:text-white border border-[#dedad2] text-xs font-bold font-mono transition-colors duration-200"
                >
                  <Instagram size={15} />
                  <span>Instagram</span>
                </a>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};

export default Contributors;
