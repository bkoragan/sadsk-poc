-- TPC-C schema and initial population (TPC-C specification 5.11, clauses 1.3 and 4.3.3), written for
-- this study. :w warehouses; text fields are shorter and less random than the specification asks.
DROP TABLE IF EXISTS warehouse, district, customer, history, new_order, orders, order_line, item, stock;
CREATE TABLE warehouse (w_id int PRIMARY KEY, w_name varchar(10), w_street_1 varchar(20), w_city varchar(20), w_state char(2), w_zip char(9), w_tax numeric(4,4), w_ytd numeric(12,2));
CREATE TABLE district (d_id int, d_w_id int, d_name varchar(10), d_street_1 varchar(20), d_city varchar(20), d_state char(2), d_zip char(9), d_tax numeric(4,4), d_ytd numeric(12,2), d_next_o_id int, PRIMARY KEY (d_w_id, d_id));
CREATE TABLE customer (c_id int, c_d_id int, c_w_id int, c_first varchar(16), c_middle char(2), c_last varchar(16), c_street_1 varchar(20), c_city varchar(20), c_state char(2), c_zip char(9), c_phone char(16), c_since timestamp, c_credit char(2), c_credit_lim numeric(12,2), c_discount numeric(4,4), c_balance numeric(12,2), c_ytd_payment numeric(12,2), c_payment_cnt int, c_delivery_cnt int, c_data varchar(500), PRIMARY KEY (c_w_id, c_d_id, c_id));
CREATE TABLE history (h_c_id int, h_c_d_id int, h_c_w_id int, h_d_id int, h_w_id int, h_date timestamp, h_amount numeric(6,2), h_data varchar(24));
CREATE TABLE new_order (no_o_id int, no_d_id int, no_w_id int, PRIMARY KEY (no_w_id, no_d_id, no_o_id));
CREATE TABLE orders (o_id int, o_d_id int, o_w_id int, o_c_id int, o_entry_d timestamp, o_carrier_id int, o_ol_cnt int, o_all_local int, PRIMARY KEY (o_w_id, o_d_id, o_id));
CREATE TABLE order_line (ol_o_id int, ol_d_id int, ol_w_id int, ol_number int, ol_i_id int, ol_supply_w_id int, ol_delivery_d timestamp, ol_quantity int, ol_amount numeric(6,2), ol_dist_info char(24), PRIMARY KEY (ol_w_id, ol_d_id, ol_o_id, ol_number));
CREATE TABLE item (i_id int PRIMARY KEY, i_im_id int, i_name varchar(24), i_price numeric(5,2), i_data varchar(50));
CREATE TABLE stock (s_i_id int, s_w_id int, s_quantity int, s_dist_01 char(24), s_dist_02 char(24), s_dist_03 char(24), s_dist_04 char(24), s_dist_05 char(24), s_dist_06 char(24), s_dist_07 char(24), s_dist_08 char(24), s_dist_09 char(24), s_dist_10 char(24), s_ytd int, s_order_cnt int, s_remote_cnt int, s_data varchar(50), PRIMARY KEY (s_w_id, s_i_id));

SELECT setseed(0.42);
-- C_LAST: three syllables chosen by a number between 0 and 999.
CREATE OR REPLACE FUNCTION tpcc_last(n int) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT s[n / 100 + 1] || s[n / 10 % 10 + 1] || s[n % 10 + 1]
  FROM (SELECT ARRAY['BAR','OUGHT','ABLE','PRI','PRES','ESE','ANTI','CALLY','ATION','EING'] AS s) x $$;
INSERT INTO warehouse SELECT w, 'w' || w, 'street', 'city', 'NY', '123411111', round((random() * 0.2)::numeric, 4), 300000 FROM generate_series(1, :w) w;
INSERT INTO district SELECT d, w, 'd' || d, 'street', 'city', 'NY', '123411111', round((random() * 0.2)::numeric, 4), 30000, 3001 FROM generate_series(1, :w) w, generate_series(1, 10) d;
INSERT INTO customer SELECT c, d, w, 'first' || floor(random() * 100000), 'OE', tpcc_last(CASE WHEN c <= 1000 THEN c - 1 ELSE floor(random() * 1000)::int END), 'street', 'city', 'NY', '123411111',
  lpad(c::text, 16, '5'), '2026-12-01', CASE WHEN random() < 0.1 THEN 'BC' ELSE 'GC' END, 50000, round((random() * 0.5)::numeric, 4), -10, 10, 1, 0, repeat('x', 300)
  FROM generate_series(1, :w) w, generate_series(1, 10) d, generate_series(1, 3000) c;
INSERT INTO history SELECT c_id, c_d_id, c_w_id, c_d_id, c_w_id, '2026-12-01', 10, 'history' FROM customer;
INSERT INTO orders SELECT o, d, w, (o * 7919) % 3000 + 1, '2026-12-01', CASE WHEN o < 2101 THEN 1 + floor(random() * 10) END, 5 + floor(random() * 11), 1
  FROM generate_series(1, :w) w, generate_series(1, 10) d, generate_series(1, 3000) o;
INSERT INTO new_order SELECT o_id, o_d_id, o_w_id FROM orders WHERE o_id > 2100;
INSERT INTO order_line SELECT o_id, o_d_id, o_w_id, n, 1 + floor(random() * 100000), o_w_id, CASE WHEN o_id < 2101 THEN o_entry_d END, 5,
  CASE WHEN o_id < 2101 THEN 0 ELSE round((random() * 9999)::numeric, 2) END, repeat('d', 24) FROM orders, generate_series(1, o_ol_cnt) n;
INSERT INTO item SELECT i, 1 + floor(random() * 10000), 'item' || i, round((1 + random() * 99)::numeric, 2), CASE WHEN random() < 0.1 THEN 'xxORIGINALxx' ELSE 'xxxxxxxxxx' END FROM generate_series(1, 100000) i;
INSERT INTO stock SELECT i, w, 10 + floor(random() * 91), t, t, t, t, t, t, t, t, t, t, 0, 0, 0, 'data' FROM generate_series(1, :w) w, generate_series(1, 100000) i, (SELECT repeat('s', 24) t) x;
CREATE INDEX ON customer (c_w_id, c_d_id, c_last);
CREATE INDEX ON orders (o_w_id, o_d_id, o_c_id);

-- Strict stack: a role under row-level security for the session's warehouse and district.
DO $$ BEGIN CREATE ROLE tpcc_app NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
GRANT SELECT, INSERT, UPDATE, DELETE ON warehouse, district, customer, history, new_order, orders, order_line, stock TO tpcc_app;
GRANT SELECT ON item TO tpcc_app;
DO $$ DECLARE t text[]; BEGIN
  FOREACH t SLICE 1 IN ARRAY ARRAY[['warehouse','w_id',''],['district','d_w_id','d_id'],['customer','c_w_id','c_d_id'],['history','h_w_id','h_d_id'],['new_order','no_w_id','no_d_id'],
      ['orders','o_w_id','o_d_id'],['order_line','ol_w_id','ol_d_id'],['stock','s_w_id','']] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t[1]);
    EXECUTE format('CREATE POLICY scope ON %I USING (%I = current_setting(''tpcc.w'')::int%s)', t[1], t[2],
      CASE WHEN t[3] = '' THEN '' ELSE format(' AND current_setting(''tpcc.d'') IN (''*'', %I::text)', t[3]) END);
  END LOOP; END $$;
ANALYZE;
