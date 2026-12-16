--
-- PostgreSQL database dump
--
-- Dumped from database version 16.4
-- Dumped by pg_dump version 16.4
CREATE TABLE customers (id integer PRIMARY KEY, name text);
COPY public.customers (id, name) FROM stdin;
1	Ada
2	Grace
\.
--
-- PostgreSQL database dump complete
--
